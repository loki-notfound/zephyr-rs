//! Self-verifying P2P framing and restricted RPC parity tests.
//!
//! The tests cover four independent contracts:
//!
//! 1. Levin framing: the 33 byte bucket header carries the Zephyr signature,
//!    command id, request flags, protocol version, and body length, and the
//!    Cuprate codec round-trips the Zephyr bodies unchanged.
//! 2. The chain sync bodies: `NOTIFY_REQUEST_CHAIN`,
//!    `NOTIFY_RESPONSE_CHAIN_ENTRY`, `NOTIFY_REQUEST_GET_OBJECTS`, and
//!    `NOTIFY_RESPONSE_GET_OBJECTS` survive an encode/decode round trip,
//!    including the packed hash and weight blobs.
//! 3. The restricted RPC surface: a real `redb` store seeded with the nine
//!    hundred captured headers serves `/get_info`, `/get_height`, and
//!    `/json_rpc`, and every response field is compared with the C++ field
//!    list and the captured values.
//! 4. Shadow sync: a mock Levin peer serves a synthetic chain to the real
//!    client, which commits each block and advances the store tip.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use cuprate_levin::header::BucketHead;
use serde_json::{json, Value};
use zephyr_diff_oracle::{BlockVector, Vectors};
use zephyr_djed::{reserve_info, CirculatingSupply};
use zephyr_node::difficulty::{
    block_weight_limits, median, next_difficulty, weight_limit, weight_median,
    LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE,
};
use zephyr_node::p2p::{
    zephyr_protocol, BasicNodeData, BlockCompleteEntry, ChainRequest, ChainResponse, ChainState,
    CoreSyncData, GetObjectsRequest, GetObjectsResponse, HandshakeRequest, HandshakeResponse,
    LevinClient, LevinFraming, PingRequest, PingResponse, SupportFlagsRequest, SyncReport,
    TimedSyncRequest, TimedSyncResponse, ZephyrCommand, ZephyrMessage, COMMAND_HANDSHAKE_ID,
    COMMAND_PING_ID, COMMAND_TIMED_SYNC_ID, LEVIN_REQUEST_FLAGS, LEVIN_RESPONSE_FLAGS,
    NOTIFY_REQUEST_CHAIN_ID, NOTIFY_REQUEST_GET_OBJECTS_ID, NOTIFY_RESPONSE_CHAIN_ENTRY_ID,
    NOTIFY_RESPONSE_GET_OBJECTS_ID,
};
use zephyr_node::rpc::spawn as spawn_rpc;
use zephyr_node::{from_hex, to_hex, BlockRecord, NodeStore, ReserveSnapshot};
use zephyr_primitives::{
    pricing_record_size, Block, BlockHeader, Network, Transaction, TransactionPrefix, TxIn, TxOut,
    TxOutTarget,
};

/// The exact `get_info` field list from `COMMAND_RPC_GET_INFO::response_t`.
const GET_INFO_FIELDS: &[&str] = &[
    "status",
    "untrusted",
    "credits",
    "top_hash",
    "height",
    "target_height",
    "difficulty",
    "wide_difficulty",
    "difficulty_top64",
    "target",
    "tx_count",
    "tx_pool_size",
    "alt_blocks_count",
    "outgoing_connections_count",
    "incoming_connections_count",
    "rpc_connections_count",
    "white_peerlist_size",
    "grey_peerlist_size",
    "mainnet",
    "testnet",
    "stagenet",
    "nettype",
    "top_block_hash",
    "cumulative_difficulty",
    "wide_cumulative_difficulty",
    "cumulative_difficulty_top64",
    "block_size_limit",
    "block_weight_limit",
    "block_size_median",
    "block_weight_median",
    "adjusted_time",
    "start_time",
    "free_space",
    "offline",
    "bootstrap_daemon_address",
    "height_without_bootstrap",
    "was_bootstrap_ever_used",
    "database_size",
    "update_available",
    "busy_syncing",
    "version",
    "synchronized",
    "restricted",
];

/// The exact `block_header_response` field list.
const BLOCK_HEADER_FIELDS: &[&str] = &[
    "major_version",
    "minor_version",
    "timestamp",
    "prev_hash",
    "nonce",
    "pricing_record",
    "orphan_status",
    "height",
    "depth",
    "hash",
    "difficulty",
    "wide_difficulty",
    "difficulty_top64",
    "cumulative_difficulty",
    "wide_cumulative_difficulty",
    "cumulative_difficulty_top64",
    "reward",
    "block_size",
    "block_weight",
    "num_txes",
    "pow_hash",
    "long_term_weight",
    "miner_tx_hash",
    "rewards",
];

/// The exact `COMMAND_RPC_GET_RESERVE_INFO::response_t` field list.
const RESERVE_INFO_FIELDS: &[&str] = &[
    "status",
    "height",
    "hf_version",
    "pr",
    "zeph_reserve",
    "num_stables",
    "num_reserves",
    "assets",
    "assets_ma",
    "liabilities",
    "equity",
    "equity_ma",
    "reserve_ratio",
    "reserve_ratio_ma",
    "num_zyield",
    "zyield_reserve",
];

/// The exact `oracle::pricing_record` field list.
const PRICING_RECORD_FIELDS: &[&str] = &[
    "spot",
    "moving_average",
    "stable",
    "stable_ma",
    "reserve",
    "reserve_ma",
    "reserve_ratio",
    "reserve_ratio_ma",
    "yield_price",
    "timestamp",
    "signature",
];

/// The exact `hard_fork_info` field list.
const HARD_FORK_FIELDS: &[&str] = &[
    "status",
    "untrusted",
    "credits",
    "top_hash",
    "version",
    "enabled",
    "window",
    "votes",
    "threshold",
    "voting",
    "state",
    "earliest_height",
];

fn vectors() -> Vectors {
    Vectors::locate().expect("vectors directory")
}

fn hash_from_hex(value: &str) -> [u8; 32] {
    from_hex(value)
        .expect("hex hash")
        .try_into()
        .expect("32 byte hash")
}

fn key_set(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .expect("json object")
        .keys()
        .map(String::as_str)
        .collect()
}

fn expected_keys<'a>(fields: &'a [&'a str]) -> BTreeSet<&'a str> {
    fields.iter().copied().collect()
}

fn header_from_vector(header: &zephyr_diff_oracle::HeaderVector) -> BlockHeader {
    BlockHeader {
        major_version: header.major_version,
        minor_version: header.minor_version,
        timestamp: header.timestamp,
        prev_id: hash_from_hex(&header.prev_hash),
        nonce: header.nonce,
        pricing_record: header.pricing_record.to_bytes(header.major_version),
    }
}

/// Seed `store` with the captured header window and the blocks that carry
/// transactions, so the RPC sees the same chain the C++ node saw.
fn seed_store(store: &NodeStore) -> Vectors {
    let vectors = vectors();
    let blocks_file = vectors.blocks().expect("devnet_blocks.json");
    let by_height: HashMap<u64, &BlockVector> = blocks_file
        .blocks
        .iter()
        .map(|block| (block.height, block))
        .collect();
    let transactions: HashMap<String, Vec<u8>> = vectors
        .transactions()
        .expect("devnet_txs.json")
        .transactions
        .into_iter()
        .map(|tx| (tx.tx_hash, from_hex(&tx.as_hex).expect("tx hex")))
        .collect();
    let window = vectors.ma_window().expect("devnet_ma_window.json");

    for (index, header) in window.headers.iter().enumerate() {
        let block_header = header_from_vector(header);
        let mut record = BlockRecord::new(header.height, hash_from_hex(&header.hash));
        record.prev_hash = block_header.prev_id;
        record.header_blob = block_header.to_bytes();
        record.timestamp = block_header.timestamp;
        record.major_version = block_header.major_version;
        record.minor_version = block_header.minor_version;
        record.nonce = block_header.nonce;
        record.cumulative_difficulty = u128::from(header.cumulative_difficulty);
        record.difficulty = header.difficulty;
        record.reward = header.reward;
        record.block_weight = 300_000 + (index as u64 % 40) * 1_000;
        // The reference long term weight: `get_next_long_term_block_weight`
        // clamps every block of this chain to `300000 * 10 / 17`.
        record.long_term_weight = Some(header.long_term_weight);
        record.pricing_record = Some(block_header.pricing_record.clone());

        if let Some(vector) = by_height.get(&header.height) {
            let blob = from_hex(&vector.blob).expect("block hex");
            let block = Block::from_bytes(&blob).expect("parse captured block");
            record.block_blob = Some(blob);
            record.block_json = Some(vector.json.clone());
            record.tx_hashes = block.tx_hashes.clone();
            record.transactions = block
                .tx_hashes
                .iter()
                .map(|hash| {
                    let key = to_hex(hash);
                    let blob = transactions
                        .get(&key)
                        .unwrap_or_else(|| panic!("missing transaction {key}"))
                        .clone();
                    (*hash, blob)
                })
                .collect();
        } else {
            assert_eq!(header.num_txes, 0, "captured tx header without a block");
        }

        store.commit_block(&record).expect("commit seeded block");
    }

    vectors
}

fn seed_reserve(store: &NodeStore, window: &zephyr_diff_oracle::MaWindowFile) {
    let snapshot = &window.reserve_info;
    let supply = CirculatingSupply {
        zeph: snapshot.zeph_reserve.parse().expect("zeph reserve"),
        stables: snapshot.num_stables.parse().expect("num stables"),
        reserves: snapshot.num_reserves.parse().expect("num reserves"),
        yield_coins: snapshot.num_zyield.parse().expect("num zyield"),
        yield_reserve: snapshot.zyield_reserve.parse().expect("zyield reserve"),
    };
    let tip = store.tip().expect("tip").expect("seeded tip").0;
    store
        .set_reserve_snapshot(&ReserveSnapshot {
            height: tip,
            supply,
            already_generated_coins: 0,
            pricing_record_height: tip,
        })
        .expect("seed reserve snapshot");
}

struct RpcGuard {
    address: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RpcGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn start_rpc(store: Arc<NodeStore>, network: Network, fixed_difficulty: Option<u64>) -> RpcGuard {
    let (address, shutdown, handle) = spawn_rpc(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        store,
        network,
        fixed_difficulty,
    )
    .expect("bind RPC server");
    RpcGuard {
        address,
        shutdown,
        handle: Some(handle),
    }
}

fn http_request(address: SocketAddr, request: &str) -> Value {
    let mut stream = TcpStream::connect(address).expect("connect to RPC server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("http header terminator");
    let head = String::from_utf8_lossy(&response[..split]);
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "unexpected status line: {head}"
    );
    serde_json::from_slice(&response[split + 4..]).expect("json response")
}

fn http_get(address: SocketAddr, path: &str) -> Value {
    http_request(
        address,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
}

fn http_json_rpc(address: SocketAddr, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": method,
        "params": params,
    })
    .to_string();
    http_request(
        address,
        &format!(
            "POST /json_rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

#[test]
fn levin_handshake_framing_round_trip() {
    let network = Network::Mainnet;
    let mut node_data = BasicNodeData::local(network, 0x1122_3344_5566_7788);
    node_data.rpc_port = 17767;
    node_data.support_flags = 1;
    let request = HandshakeRequest {
        node_data,
        payload_data: CoreSyncData::new(637_601, 637_602, [0xab; 32], 11),
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::HandshakeRequest(request.clone()))
        .expect("encode handshake");

    assert!(bytes.len() > 33);
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(head.signature, 0x0101010101012101);
    assert_eq!(head.command, ZephyrCommand::Handshake);
    assert_eq!(u32::from(head.command), COMMAND_HANDSHAKE_ID);
    assert_eq!(head.flags.bits(), LEVIN_REQUEST_FLAGS);
    assert!(head.have_to_return_data);
    assert_eq!(head.return_code, 0);
    assert_eq!(head.protocol_version, 1);
    assert_eq!(head.size as usize, bytes.len() - 33);
    assert_eq!(zephyr_protocol().signature, head.signature);

    let body = &bytes[33..];
    assert_eq!(&body[..9], b"\x01\x11\x01\x01\x01\x01\x02\x01\x01");
    for field in [
        b"node_data".as_slice(),
        b"payload_data",
        b"network_id",
        b"peer_id",
        b"my_port",
        b"rpc_port",
        b"support_flags",
        b"current_height",
        b"cumulative_difficulty",
        b"top_id",
        b"top_version",
    ] {
        assert!(
            body.windows(field.len()).any(|window| window == field),
            "missing epee field {}",
            String::from_utf8_lossy(field)
        );
    }

    let mut decoder = LevinFraming::default();
    let decoded = decoder.push(&bytes).expect("decode").expect("message");
    assert_eq!(decoded, ZephyrMessage::HandshakeRequest(request));

    let response = HandshakeResponse {
        node_data: BasicNodeData::local(network, 42),
        payload_data: CoreSyncData::new(900, 3_600, [0xcd; 32], 11),
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::HandshakeResponse(response.clone()))
        .expect("encode response");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(head.flags.bits(), LEVIN_RESPONSE_FLAGS);
    assert!(!head.have_to_return_data);
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::HandshakeResponse(response)
    );
}

#[test]
fn levin_chain_sync_round_trip() {
    let request = ChainRequest {
        block_ids: vec![[1_u8; 32], [2_u8; 32], [3_u8; 32]].into(),
        prune: false,
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::RequestChain(request.clone()))
        .expect("encode chain request");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(head.command, ZephyrCommand::RequestChain);
    assert_eq!(u32::from(head.command), NOTIFY_REQUEST_CHAIN_ID);
    assert_eq!(head.flags.bits(), LEVIN_REQUEST_FLAGS);
    assert!(!head.have_to_return_data);
    assert!(bytes[33..].windows(9).any(|window| window == b"block_ids"));
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::RequestChain(request)
    );

    let response = ChainResponse {
        start_height: 10,
        total_height: 900,
        cumulative_difficulty: 901,
        cumulative_difficulty_top64: 0,
        m_block_ids: vec![[9_u8; 32], [10_u8; 32]].into(),
        m_block_weights: zephyr_node::p2p::U64List(vec![300_000, 301_000]),
        first_block: bytes::Bytes::from_static(b"block-one"),
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::ChainResponse(response.clone()))
        .expect("encode chain response");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(u32::from(head.command), NOTIFY_RESPONSE_CHAIN_ENTRY_ID);
    let mut decoder = LevinFraming::default();
    let decoded = decoder.push(&bytes).expect("decode").expect("message");
    let ZephyrMessage::ChainResponse(decoded) = decoded else {
        panic!("expected a chain response");
    };
    assert_eq!(decoded, response);
    assert_eq!(decoded.m_block_weights.0, vec![300_000, 301_000]);
    assert_eq!(decoded.wide_difficulty(), 901);

    let object_request = GetObjectsRequest {
        blocks: vec![[4_u8; 32]].into(),
        prune: false,
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::RequestObjects(object_request.clone()))
        .expect("encode object request");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(u32::from(head.command), NOTIFY_REQUEST_GET_OBJECTS_ID);
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::RequestObjects(object_request)
    );

    let object_response = GetObjectsResponse {
        blocks: vec![BlockCompleteEntry {
            pruned: false,
            block: bytes::Bytes::from_static(b"block"),
            block_weight: 0,
            txs: vec![bytes::Bytes::from_static(b"tx")],
        }],
        missed_ids: Vec::new().into(),
        current_blockchain_height: 900,
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::GetObjectsResponse(object_response.clone()))
        .expect("encode object response");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(u32::from(head.command), NOTIFY_RESPONSE_GET_OBJECTS_ID);
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::GetObjectsResponse(object_response)
    );

    let timed_sync = TimedSyncRequest {
        payload_data: CoreSyncData::new(900, 901, [0x11; 32], 11),
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::TimedSyncRequest(timed_sync.clone()))
        .expect("encode timed sync");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(u32::from(head.command), COMMAND_TIMED_SYNC_ID);
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::TimedSyncRequest(timed_sync)
    );

    let timed_sync_response = TimedSyncResponse {
        payload_data: CoreSyncData::new(901, 902, [0x12; 32], 11),
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::TimedSyncResponse(
            timed_sync_response.clone(),
        ))
        .expect("encode timed sync response");
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::TimedSyncResponse(timed_sync_response)
    );

    let ping = PingRequest;
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::PingRequest(ping))
        .expect("encode ping");
    let mut header_bytes = BytesMut::from(&bytes[..33]);
    let head = BucketHead::<ZephyrCommand>::from_bytes(&mut header_bytes);
    assert_eq!(u32::from(head.command), COMMAND_PING_ID);
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::PingRequest(PingRequest)
    );

    let pong = PingResponse {
        status: "OK".to_owned(),
        peer_id: 7,
    };
    let mut framing = LevinFraming::default();
    let bytes = framing
        .encode(ZephyrMessage::PingResponse(pong.clone()))
        .expect("encode pong");
    let mut decoder = LevinFraming::default();
    assert_eq!(
        decoder.push(&bytes).expect("decode").expect("message"),
        ZephyrMessage::PingResponse(pong)
    );
}

#[test]
fn levin_rejects_foreign_signature_and_oversized_bucket() {
    let mut framing = LevinFraming::default();
    let mut bytes = framing
        .encode(ZephyrMessage::PingRequest(PingRequest))
        .expect("encode ping")
        .to_vec();
    bytes[0] ^= 0x01;
    let error = framing.push(&bytes).expect_err("foreign signature");
    assert!(matches!(
        error,
        zephyr_node::p2p::P2pError::Levin(cuprate_levin::BucketError::InvalidHeaderSignature)
    ));

    let mut head = BytesMut::new();
    let mut bytes = framing
        .encode(ZephyrMessage::PingRequest(PingRequest))
        .expect("encode ping");
    head.extend_from_slice(&bytes);
    bytes = head.freeze();
    let mut oversized = BytesMut::from(&bytes[..33]);
    let mut header = BucketHead::<ZephyrCommand>::from_bytes(&mut oversized);
    header.size = u64::MAX;
    let mut encoded = BytesMut::new();
    header.write_bytes_into(&mut encoded);
    let mut framing = LevinFraming::default();
    let error = framing
        .push(&encoded)
        .expect_err("oversized bucket must be rejected");
    assert!(matches!(
        error,
        zephyr_node::p2p::P2pError::Levin(cuprate_levin::BucketError::BucketExceededMaxSize)
    ));
}

#[test]
fn difficulty_and_weight_policy_match_the_reference_helpers() {
    // Fewer than six blocks always returns the genesis difficulty.
    assert_eq!(
        next_difficulty(&[0, 120, 240, 360, 480], &[1, 2, 3, 4, 5], 120),
        1
    );

    // A clamped LWMA:
    //   solve times of one second are clamped to target / 20 = 6,
    //   seventy entries use a 69 block window, harmonic mean 998,
    //   next = 998 * 120 / LWMA, truncated like the C++ cast.
    let timestamps: Vec<u64> = (0..70).map(|index| 1_000 + index).collect();
    let cumulative: Vec<u128> = (0..70).map(|index| (index as u128 + 1) * 1000).collect();
    assert_eq!(next_difficulty(&timestamps, &cumulative, 120), 19_959);

    // epee median: odd sizes pick the middle, even sizes average the two
    // middle elements with the overflow safe formula.
    assert_eq!(median(&[3, 1, 2]), 2);
    assert_eq!(median(&[4, 1, 3, 2]), 2);
    assert_eq!(median(&[u64::MAX, u64::MAX]), u64::MAX);
    assert_eq!(median(&[]), 0);

    // The short chain weight rule clamps to the full reward zone.
    assert_eq!(weight_median(&[1_000, 2_000]), 300_000);
    assert_eq!(weight_limit(&[1_000, 2_000]), 600_000);
    let weights = [400_000, 500_000, 600_000];
    assert_eq!(weight_median(&weights), 500_000);
    assert_eq!(weight_limit(&weights), 1_000_000);
}

#[test]
fn restricted_rpc_matches_reference_fields_and_values() {
    let store = NodeStore::in_memory().expect("open store");
    store.set_network(Network::Mainnet).expect("network");
    let vectors = seed_store(&store);
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    seed_reserve(&store, &window);

    let tip = store.tip().expect("tip").expect("seeded tip");
    let tip_header = window.headers.last().expect("tip header");
    let chain_height = tip.0 + 1;
    let total_transactions = store.total_transactions().expect("tx count");
    let weights = store.recent_weights(100).expect("weights");
    // At height 637600 the C++ node is past the 100000 block long term
    // window, so the median is the short term median bounded below by the
    // long term effective median (`update_next_cumulative_weight_limit`).
    assert!(chain_height >= LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE);
    let long_term = store
        .long_term_weights(
            chain_height - LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE,
            LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE as usize,
        )
        .expect("long term weights");
    assert!(long_term.iter().all(|&weight| weight == 176_470));
    let expected_median = block_weight_limits(&weights, Some(median(&long_term))).median;
    assert_eq!(expected_median, weight_median(&weights).max(300_000));
    let snapshot = &window.reserve_info;
    let supply = CirculatingSupply {
        zeph: snapshot.zeph_reserve.parse().expect("zeph"),
        stables: snapshot.num_stables.parse().expect("stables"),
        reserves: snapshot.num_reserves.parse().expect("reserves"),
        yield_coins: snapshot.num_zyield.parse().expect("zyield"),
        yield_reserve: snapshot.zyield_reserve.parse().expect("yield reserve"),
    };
    let tip_pricing = store
        .pricing_record(tip.0)
        .expect("tip pricing record")
        .expect("tip pricing record");
    let history = store.pricing_history(900).expect("pricing history");
    let expected = reserve_info(&supply, &tip_pricing, &history, tip_header.major_version);

    let guard = start_rpc(Arc::new(store), Network::Mainnet, Some(1));
    let address = guard.address;

    // /get_info.
    let info = http_get(address, "/get_info");
    assert_eq!(key_set(&info), expected_keys(GET_INFO_FIELDS));
    assert_eq!(info["status"], "OK");
    // `ZEPH-RS-02` / `ZR-14`: this store's proof of work was never verified
    // (no RandomX backend), so the node reports the chain as untrusted. The
    // C++ field is only `false` when the daemon verified its own chain.
    assert_eq!(info["untrusted"], true);
    assert_eq!(info["height"], chain_height);
    assert_eq!(info["target_height"], 0);
    assert_eq!(info["difficulty"], 1);
    assert_eq!(info["wide_difficulty"], "0x1");
    assert_eq!(info["difficulty_top64"], 0);
    assert_eq!(info["target"], 120);
    assert_eq!(info["tx_count"], 47);
    assert_eq!(total_transactions, 900 + 47);
    assert_eq!(info["mainnet"], true);
    assert_eq!(info["testnet"], false);
    assert_eq!(info["stagenet"], false);
    assert_eq!(info["nettype"], "mainnet");
    assert_eq!(info["top_block_hash"], tip_header.hash);
    assert_eq!(
        info["cumulative_difficulty"],
        tip_header.cumulative_difficulty
    );
    assert_eq!(
        info["wide_cumulative_difficulty"],
        format!("0x{:x}", tip_header.cumulative_difficulty)
    );
    assert_eq!(info["cumulative_difficulty_top64"], 0);
    assert_eq!(info["block_size_median"], expected_median);
    assert_eq!(info["block_weight_median"], expected_median);
    assert_eq!(info["block_size_limit"], expected_median * 2);
    assert_eq!(info["block_weight_limit"], expected_median * 2);
    assert_eq!(info["start_time"], 0);
    assert_eq!(info["free_space"], u64::MAX);
    assert_eq!(info["version"], "");
    assert_eq!(info["synchronized"], true);
    assert_eq!(info["restricted"], true);
    let adjusted_expected = {
        let timestamps: Vec<u64> = window.headers[window.headers.len() - 60..]
            .iter()
            .map(|header| header.timestamp)
            .collect();
        let median = median(&timestamps);
        let projected = median + 61 * 120 / 2;
        let current = timestamps.last().copied().unwrap_or_default() + 120;
        current.min(projected)
    };
    assert_eq!(info["adjusted_time"], adjusted_expected);

    // /get_height and its C++ alias.
    for path in ["/get_height", "/getheight"] {
        let height = http_get(address, path);
        assert_eq!(height["status"], "OK");
        assert_eq!(height["untrusted"], false);
        assert_eq!(height["height"], chain_height);
        assert_eq!(height["hash"], tip_header.hash);
    }

    // /json_rpc get_info returns the same object as the plain endpoint.
    let rpc_info = http_json_rpc(address, "get_info", json!({}));
    assert_eq!(rpc_info["jsonrpc"], "2.0");
    assert_eq!(rpc_info["id"], 7);
    assert_eq!(rpc_info["result"], info);

    // get_last_block_header.
    let last = http_json_rpc(address, "get_last_block_header", json!({}));
    let result = &last["result"];
    assert_eq!(
        key_set(result),
        expected_keys(&["status", "untrusted", "credits", "top_hash", "block_header"])
    );
    assert_eq!(result["status"], "OK");
    let header = &result["block_header"];
    assert_eq!(key_set(header), expected_keys(BLOCK_HEADER_FIELDS));
    assert_eq!(header["major_version"], tip_header.major_version);
    assert_eq!(header["minor_version"], tip_header.minor_version);
    assert_eq!(header["timestamp"], tip_header.timestamp);
    assert_eq!(header["prev_hash"], tip_header.prev_hash);
    assert_eq!(header["nonce"], tip_header.nonce);
    assert_eq!(header["orphan_status"], false);
    assert_eq!(header["height"], tip_header.height);
    assert_eq!(header["depth"], 0);
    assert_eq!(header["hash"], tip_header.hash);
    assert_eq!(header["difficulty"], tip_header.difficulty);
    assert_eq!(
        header["wide_difficulty"],
        format!("0x{:x}", tip_header.difficulty)
    );
    assert_eq!(
        header["cumulative_difficulty"],
        tip_header.cumulative_difficulty
    );
    assert_eq!(header["reward"], tip_header.reward);
    assert_eq!(header["num_txes"], tip_header.num_txes);
    assert_eq!(header["long_term_weight"], tip_header.long_term_weight);
    assert_eq!(header["pow_hash"], "");
    assert_eq!(header["rewards"], json!([]));
    assert_eq!(
        key_set(&header["pricing_record"]),
        expected_keys(PRICING_RECORD_FIELDS)
    );
    assert_eq!(
        header["pricing_record"],
        serde_json::to_value(&tip_header.pricing_record).expect("pricing record")
    );

    // get_block_header_by_height at the tip equals the last header.
    let by_height = http_json_rpc(
        address,
        "get_block_header_by_height",
        json!({"height": tip.0}),
    );
    assert_eq!(by_height["result"]["block_header"], *header);

    // An early height with a stored full block exposes the miner transaction
    // id the C++ node reports.
    let first = &window.headers[0];
    let first_block = http_json_rpc(
        address,
        "get_block_header_by_height",
        json!({"height": first.height}),
    );
    let first_header = &first_block["result"]["block_header"];
    assert_eq!(first_header["hash"], first.hash);
    assert_eq!(first_header["prev_hash"], first.prev_hash);
    assert_eq!(first_header["timestamp"], first.timestamp);
    assert_eq!(first_header["miner_tx_hash"], first.miner_tx_hash);
    assert_eq!(first_header["depth"], chain_height - first.height - 1);

    // Height above the tip is the C++ TOO_BIG_HEIGHT error.
    let too_big = http_json_rpc(
        address,
        "get_block_header_by_height",
        json!({"height": chain_height}),
    );
    assert_eq!(too_big["error"]["code"], -2);
    assert_eq!(
        too_big["error"]["message"],
        format!(
            "Requested block height: {chain_height} greater than current top block height: {}",
            chain_height - 1
        )
    );

    // get_reserve_info is recomputed from the stored snapshot and the tip
    // pricing record.
    let reserve = http_json_rpc(address, "get_reserve_info", json!({}));
    let reserve = &reserve["result"];
    assert_eq!(key_set(reserve), expected_keys(RESERVE_INFO_FIELDS));
    assert_eq!(reserve["status"], "OK");
    assert_eq!(reserve["height"], chain_height);
    assert_eq!(reserve["hf_version"], 11);
    assert_eq!(
        reserve["pr"],
        serde_json::to_value(&tip_header.pricing_record).expect("pricing record")
    );
    let captured = &window.reserve_info;
    assert_eq!(reserve["zeph_reserve"], captured.zeph_reserve);
    assert_eq!(reserve["num_stables"], captured.num_stables);
    assert_eq!(reserve["num_reserves"], captured.num_reserves);
    assert_eq!(reserve["num_zyield"], captured.num_zyield);
    assert_eq!(reserve["zyield_reserve"], captured.zyield_reserve);
    assert_eq!(reserve["assets"], expected.assets.to_string());
    assert_eq!(reserve["assets_ma"], expected.assets_ma.to_string());
    assert_eq!(reserve["liabilities"], expected.liabilities.to_string());
    assert_eq!(reserve["equity"], expected.equity.to_string());
    assert_eq!(reserve["equity_ma"], expected.equity_ma.to_string());
    assert_eq!(
        reserve["reserve_ratio"],
        format!("{:.6}", expected.reserve_ratio)
    );
    assert_eq!(
        reserve["reserve_ratio_ma"],
        format!("{:.6}", expected.reserve_ratio_ma)
    );

    // hard_fork_info reports the height scheduled version and the voting
    // window exactly.
    let hard_fork = http_json_rpc(address, "hard_fork_info", json!({}));
    let hard_fork = &hard_fork["result"];
    assert_eq!(key_set(hard_fork), expected_keys(HARD_FORK_FIELDS));
    assert_eq!(hard_fork["status"], "OK");
    assert_eq!(hard_fork["version"], 11);
    assert_eq!(hard_fork["enabled"], true);
    assert_eq!(hard_fork["window"], 900);
    assert_eq!(hard_fork["votes"], 900);
    assert_eq!(hard_fork["threshold"], 0);
    assert_eq!(hard_fork["voting"], 11);
    assert_eq!(hard_fork["earliest_height"], 536_000);
    assert!(
        hard_fork["state"].as_u64().unwrap_or(9) <= 2,
        "state must be a HardFork::State value"
    );

    // Unknown methods return the epee JSON-RPC fallthrough.
    let unknown = http_json_rpc(address, "not_a_method", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);
    assert_eq!(
        unknown["error"]["message"],
        "Method not found: not_a_method"
    );

    // The store is owned by the server from here on; the guard shuts it down.
    drop(guard);
}

#[test]
fn short_chain_history_matches_the_cpp_sparse_pattern() {
    let store = NodeStore::in_memory().expect("open store");
    store.set_network(Network::Mainnet).expect("network");
    for height in 0..25_u64 {
        let mut record = BlockRecord::new(height, [height as u8 + 1; 32]);
        record.header_blob = vec![height as u8];
        record.timestamp = height;
        record.cumulative_difficulty = u128::from(height);
        record.difficulty = 1;
        record.block_weight = 300_000;
        store.commit_block(&record).expect("commit block");
    }
    let ids = store.short_chain_history().expect("chain history");
    let heights: Vec<u64> = ids.iter().map(|id| u64::from(id[0]) - 1).collect();
    // `Blockchain::get_short_chain_history`: ten sequential ids, then a
    // doubling back offset, and genesis last when the walk does not land on
    // it.
    assert_eq!(
        heights,
        vec![24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 12, 8, 0]
    );
    let unique: BTreeSet<[u8; 32]> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "history ids must be unique");
}

/// The HF11 miner output `validate_miner_transaction` requires for a coinbase
/// only block at `height` on a chain of coinbase only blocks whose genesis
/// reward is `GENESIS_BLOCK_REWARD`: the base reward minus the reserve and
/// yield rewards. Genesis itself keeps a placeholder amount.
fn synthetic_miner_amount(height: u64) -> u64 {
    if height == 0 {
        return 1_000_000;
    }
    let mut generated = zephyr_node::validator::GENESIS_BLOCK_REWARD;
    let mut base = 0;
    for _ in 1..=height {
        base = zephyr_node::block_reward(0, 1, generated).expect("reward");
        generated = zephyr_node::next_generated_coins(generated, base);
    }
    base - zephyr_djed::reserve_reward(base, 11) - zephyr_djed::zeph_yield_reward(base)
}

/// Build the block header, coinbase, and optional non-coinbase transaction of
/// a synthetic chain used by the mock peer test.
fn synthetic_block(
    prev: [u8; 32],
    height: u64,
    timestamp: u64,
    with_transaction: bool,
) -> (Block, Vec<Vec<u8>>) {
    let asset = b"ZPH".to_vec();
    let miner = Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: height + 60,
            vin: vec![TxIn::Gen { height }],
            vout: vec![TxOut {
                amount: synthetic_miner_amount(height),
                target: TxOutTarget::TaggedKey {
                    key: [0x11; 32],
                    asset_type: asset.clone(),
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
    };
    let mut tx_hashes = Vec::new();
    let mut tx_blobs = Vec::new();
    if with_transaction {
        let transaction = Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: 0,
                vin: vec![TxIn::Key {
                    amount: 10_000,
                    asset_type: asset.clone(),
                    key_offsets: vec![0],
                    k_image: [0x33; 32],
                }],
                vout: vec![TxOut {
                    amount: 9_000,
                    target: TxOutTarget::TaggedKey {
                        key: [0x44; 32],
                        asset_type: asset,
                        view_tag: 1,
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
        };
        tx_hashes.push(transaction.hash());
        tx_blobs.push(transaction.to_bytes());
    }
    let block = Block {
        header: BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp,
            prev_id: prev,
            nonce: 0,
            pricing_record: vec![0; pricing_record_size(11)],
        },
        miner_tx: miner,
        tx_hashes,
    };
    (block, tx_blobs)
}

fn entry_for(block: &Block, tx_blobs: &[Vec<u8>]) -> BlockCompleteEntry {
    let blob = block.to_bytes();
    BlockCompleteEntry {
        pruned: false,
        block_weight: blob.len() as u64,
        block: blob.into(),
        txs: tx_blobs.iter().map(|blob| blob.clone().into()).collect(),
    }
}

#[test]
fn shadow_sync_commits_blocks_from_a_mock_levin_peer() {
    // `ZR-25`: a fixed difficulty and a block supplied hard fork version are
    // only allowed on a network without a static schedule.
    let network = Network::Fakechain;
    let (genesis, _) = synthetic_block([0_u8; 32], 0, 1_700_000_000, false);
    let genesis_id = genesis.id();
    // Coinbase only blocks: a transaction must now carry valid RingCT, ring
    // members, and key images (covered by `tests/audit_08b.rs`).
    let (block_one, one_txs) = synthetic_block(genesis_id, 1, 1_700_000_120, false);
    let one_id = block_one.id();
    let (block_two, two_txs) = synthetic_block(one_id, 2, 1_700_000_240, false);
    let two_id = block_two.id();
    let (block_three, three_txs) = synthetic_block(two_id, 3, 1_700_000_360, false);
    let three_id = block_three.id();
    let entries = vec![
        entry_for(&block_one, &one_txs),
        entry_for(&block_two, &two_txs),
        entry_for(&block_three, &three_txs),
    ];
    let expected_ids = vec![one_id, two_id, three_id];

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock peer");
    let address = listener.local_addr().expect("mock peer address");
    let peer_entries = entries.clone();
    let peer_ids = expected_ids.clone();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("peer read timeout");
        let mut framing = LevinFraming::default();

        let message = framing.read(&mut stream).expect("read handshake");
        assert!(matches!(message, ZephyrMessage::HandshakeRequest(_)));
        framing
            .write(
                &mut stream,
                ZephyrMessage::HandshakeResponse(HandshakeResponse {
                    node_data: BasicNodeData::local(network, 0xAABB),
                    payload_data: CoreSyncData::new(4, 4, three_id, 11),
                }),
            )
            .expect("write handshake");

        // A C++ `zephyrd` peer asks for support flags when the handshake
        // advertised none, pings the connection, and sends periodic timed
        // sync requests. All three are answered while the client waits for
        // the chain response.
        framing
            .write(
                &mut stream,
                ZephyrMessage::SupportFlagsRequest(SupportFlagsRequest),
            )
            .expect("write support flags request");
        framing
            .write(&mut stream, ZephyrMessage::PingRequest(PingRequest))
            .expect("write ping");
        framing
            .write(
                &mut stream,
                ZephyrMessage::TimedSyncRequest(TimedSyncRequest {
                    payload_data: CoreSyncData::default(),
                }),
            )
            .expect("write timed sync request");

        let message = framing.read(&mut stream).expect("read chain request");
        let ZephyrMessage::RequestChain(chain) = message else {
            panic!("expected a chain request, got {message:?}");
        };
        assert_eq!(chain.block_ids.0, vec![genesis_id]);

        let message = framing.read(&mut stream).expect("read support flags");
        let ZephyrMessage::SupportFlagsResponse(flags) = message else {
            panic!("expected a support flags response, got {message:?}");
        };
        assert_eq!(flags.support_flags, 0);
        let message = framing.read(&mut stream).expect("read pong");
        let ZephyrMessage::PingResponse(pong) = message else {
            panic!("expected a pong, got {message:?}");
        };
        assert_eq!(pong.status, "OK");
        // The pong carries the client's own peer id, never an echo of ours.
        assert_ne!(pong.peer_id, 0xAABB);
        let message = framing.read(&mut stream).expect("read timed sync response");
        let ZephyrMessage::TimedSyncResponse(sync) = message else {
            panic!("expected a timed sync response, got {message:?}");
        };
        assert_eq!(sync.payload_data.current_height, 1);
        assert_eq!(sync.payload_data.top_id, genesis_id);

        let mut ids = vec![genesis_id];
        ids.extend(peer_ids.iter().copied());
        framing
            .write(
                &mut stream,
                ZephyrMessage::ChainResponse(ChainResponse {
                    start_height: 0,
                    total_height: 4,
                    cumulative_difficulty: 4,
                    cumulative_difficulty_top64: 0,
                    m_block_ids: ids.into(),
                    m_block_weights: zephyr_node::p2p::U64List::default(),
                    first_block: block_one.to_bytes().into(),
                }),
            )
            .expect("write chain response");

        let message = framing.read(&mut stream).expect("read object request");
        let ZephyrMessage::RequestObjects(objects) = message else {
            panic!("expected an object request, got {message:?}");
        };
        assert_eq!(objects.blocks.0, peer_ids);
        framing
            .write(
                &mut stream,
                ZephyrMessage::GetObjectsResponse(GetObjectsResponse {
                    blocks: peer_entries,
                    missed_ids: Vec::new().into(),
                    current_blockchain_height: 4,
                }),
            )
            .expect("write object response");

        let message = framing.read(&mut stream).expect("read ping");
        assert!(matches!(message, ZephyrMessage::PingRequest(_)));
        framing
            .write(
                &mut stream,
                ZephyrMessage::PingResponse(PingResponse {
                    status: "OK".to_owned(),
                    peer_id: 0xAABB,
                }),
            )
            .expect("write pong");
    });

    let store = NodeStore::in_memory().expect("open store");
    store.set_network(network).expect("network");
    let mut record = BlockRecord::new(0, genesis_id);
    record.header_blob = genesis.header.to_bytes();
    record.block_blob = Some(genesis.to_bytes());
    record.timestamp = genesis.header.timestamp;
    record.major_version = genesis.header.major_version;
    record.minor_version = genesis.header.minor_version;
    record.nonce = genesis.header.nonce;
    record.difficulty = 1;
    record.cumulative_difficulty = 1;
    record.block_weight = genesis.to_bytes().len() as u64;
    record.pricing_record = Some(genesis.header.pricing_record.clone());
    // Like `seed_genesis`, the genesis carries the reserve snapshot that
    // seeds `already_generated_coins`, so the base reward of every synced
    // block is known and its coinbase amounts are checked.
    record.reserve = Some(zephyr_node::build_reserve_snapshot(
        0,
        &CirculatingSupply::default(),
        zephyr_node::validator::GENESIS_BLOCK_REWARD,
        0,
    ));
    store.commit_block(&record).expect("seed genesis");

    let local = ChainState::from_store(&store).expect("local state");
    assert_eq!(local.height, 1);
    let client = LevinClient::connect(
        &address.to_string(),
        network,
        local,
        Duration::from_secs(10),
    )
    .expect("connect")
    .with_fixed_difficulty(Some(1));
    // `ZR-14`: with `pow-verify` the backend is installed through the client
    // and every synced block is checked by it.
    #[cfg(feature = "pow-verify")]
    let client = client.with_pow(Arc::new(zephyr_node::FixedDifficultyVerifier));
    let mut client = client;
    assert_eq!(client.peer().peer_id, 0xAABB);
    assert_eq!(client.peer().payload.current_height, 4);

    let report: SyncReport = client.sync(&store, usize::MAX).expect("sync");
    assert_eq!(report.peer_height, 4);
    assert_eq!(report.start_height, 0);
    assert_eq!(report.blocks_committed, 3);
    assert_eq!(store.chain_height().expect("chain height"), 4);
    assert_eq!(store.tip().expect("tip"), Some((3, three_id)));

    let one = store.height_meta(1).expect("meta").expect("block one");
    assert_eq!(one.hash, one_id);
    assert_eq!(one.prev_hash, genesis_id);
    assert_eq!(one.difficulty, 1);
    assert_eq!(one.cumulative_difficulty, 2);
    assert_eq!(one.timestamp, 1_700_000_120);
    assert!(one.tx_hashes.is_empty());
    // Every coinbase output was indexed and the ledger stays complete.
    assert_eq!(store.output_count().expect("outputs"), 4);
    assert!(store.ledger_complete().expect("ledger"));
    assert_eq!(report.pow_checked, cfg!(feature = "pow-verify"));

    let pong = client.ping().expect("ping");
    assert_eq!(pong.status, "OK");
    assert_eq!(pong.peer_id, 0xAABB);

    peer.join().expect("mock peer thread");
}
