//! Native Zephyr Levin P2P client.
//!
//! The framing, fragmentation, size limits, and Epee binary encoding are
//! reused from the Cuprate reference crates (`cuprate-levin` and
//! `cuprate-epee-encoding`) instead of being reimplemented. This module only
//! supplies the Zephyr message bodies, which are copied field for field from
//! `../reference/zephyr/src/p2p/p2p_protocol_defs.h` and
//! `../reference/zephyr/src/cryptonote_protocol/cryptonote_protocol_defs.h`.
//!
//! The client speaks the same subset as `zephyrd`:
//!
//! - `COMMAND_HANDSHAKE` (1001), `COMMAND_TIMED_SYNC` (1002), `COMMAND_PING`
//!   (1003),
//! - `NOTIFY_REQUEST_CHAIN` (2006) and `NOTIFY_RESPONSE_CHAIN_ENTRY` (2007),
//! - `NOTIFY_REQUEST_GET_OBJECTS` (2003) and `NOTIFY_RESPONSE_GET_OBJECTS`
//!   (2004),
//! - `NOTIFY_NEW_BLOCK` (2001) and `NOTIFY_NEW_TRANSACTIONS` (2002), which are
//!   accepted and handed to the caller but never generated.
//!
//! `BlockCompleteEntry` keeps Zephyr's transaction blobs (`tx_blob`s) rather
//! than Cuprate's Monero oriented `TransactionBlobs` split, because Zephyr
//! always answers unpruned object requests with the plain blob vector branch
//! of `block_complete_entry`.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use cuprate_epee_encoding::{
    epee_object, from_bytes, to_bytes, EpeeValue, EpeeValueLimits, Marker,
};
use cuprate_levin::header::{Flags, HEADER_SIZE};
use cuprate_levin::{
    BucketBuilder, BucketError, LevinBody, LevinCommand, LevinMessage, LevinMessageCodec,
    MessageType, Protocol,
};
use thiserror::Error;
use tokio_util::codec::{Decoder, Encoder};
use zephyr_primitives::{Block, Network, Transaction};

use crate::checkpoints::Checkpoints;
use crate::difficulty::{
    block_weight_limits_for_store, difficulty_blocks_count, difficulty_window_start,
    next_block_version, next_difficulty_for_store, next_difficulty_for_window,
    DIFFICULTY_BLOCKS_COUNT,
};
use crate::storage::{to_hex, BlockRecord, Hash32, NodeError, NodeStore};
use crate::validator::{
    block_reward, build_reserve_snapshot, next_generated_coins, BlockValidator, ChainLink,
    SharedPowVerifier, ValidationContext, ValidatorConfig, TIMESTAMP_CHECK_WINDOW,
    UNAUDITABLE_ZEPH_AMOUNT,
};
use zephyr_primitives::hardforks::{fork_version_for_height, schedule, HF_VERSION_V11_FORK_HEIGHT};

/// `COMMAND_HANDSHAKE` from `p2p_protocol_defs.h`.
pub const COMMAND_HANDSHAKE_ID: u32 = 1001;
/// `COMMAND_TIMED_SYNC`.
pub const COMMAND_TIMED_SYNC_ID: u32 = 1002;
/// `COMMAND_PING`.
pub const COMMAND_PING_ID: u32 = 1003;
/// `COMMAND_REQUEST_SUPPORT_FLAGS`.
pub const COMMAND_REQUEST_SUPPORT_FLAGS_ID: u32 = 1007;
/// `NOTIFY_NEW_BLOCK`.
pub const NOTIFY_NEW_BLOCK_ID: u32 = 2001;
/// `NOTIFY_NEW_TRANSACTIONS`.
pub const NOTIFY_NEW_TRANSACTIONS_ID: u32 = 2002;
/// `NOTIFY_REQUEST_GET_OBJECTS`.
pub const NOTIFY_REQUEST_GET_OBJECTS_ID: u32 = 2003;
/// `NOTIFY_RESPONSE_GET_OBJECTS`.
pub const NOTIFY_RESPONSE_GET_OBJECTS_ID: u32 = 2004;
/// `NOTIFY_REQUEST_CHAIN`.
pub const NOTIFY_REQUEST_CHAIN_ID: u32 = 2006;
/// `NOTIFY_RESPONSE_CHAIN_ENTRY`.
pub const NOTIFY_RESPONSE_CHAIN_ENTRY_ID: u32 = 2007;
/// `NOTIFY_NEW_FLUFFY_BLOCK`.
pub const NOTIFY_NEW_FLUFFY_BLOCK_ID: u32 = 2008;
/// `NOTIFY_REQUEST_FLUFFY_MISSING_TX`.
pub const NOTIFY_REQUEST_FLUFFY_MISSING_TX_ID: u32 = 2009;
/// `NOTIFY_GET_TXPOOL_COMPLEMENT`.
pub const NOTIFY_GET_TXPOOL_COMPLEMENT_ID: u32 = 2010;

/// Levin signature used by both Zephyr and Monero, `LEVIN_SIGNATURE`.
const LEVIN_SIGNATURE: u64 = 0x0101010101012101;
/// Levin protocol version, `LEVIN_PROTOCOL_VER_1`.
const LEVIN_PROTOCOL_VERSION: u32 = 1;
/// Maximum bucket size after the handshake, 100 MB.
const MAX_PACKET_SIZE: u64 = 100_000_000;
/// Maximum bucket size before the handshake completes, 256 KiB, matching
/// `LEVIN_INITIAL_MAX_PACKET_SIZE` in `contrib/epee/include/net/levin_base.h`.
pub const MAX_PACKET_SIZE_BEFORE_HANDSHAKE: u64 = 256 * 1024;
/// `BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT` from `cryptonote_config.h`: the most
/// block ids a `NOTIFY_RESPONSE_CHAIN_ENTRY` may carry.
pub const BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT: usize = 25_000;
/// `CRYPTONOTE_MAX_BLOCK_NUMBER` from `cryptonote_config.h`.
pub const CRYPTONOTE_MAX_BLOCK_NUMBER: u64 = 500_000_000;
/// Support flags this client advertises. Zero means no fluffy block support,
/// which is accurate: the client only performs full block shadow sync.
pub const LOCAL_SUPPORT_FLAGS: u32 = 0;

/// The Zephyr Levin protocol configuration.
///
/// Zephyr inherits the Monero Levin signature and version 1 verbatim; the
/// signature is set explicitly so a change in the Cuprate default can never
/// silently alter the wire format.
#[must_use]
pub fn zephyr_protocol() -> Protocol {
    Protocol {
        version: LEVIN_PROTOCOL_VERSION,
        signature: LEVIN_SIGNATURE,
        max_packet_size_before_handshake: MAX_PACKET_SIZE_BEFORE_HANDSHAKE,
        max_packet_size: MAX_PACKET_SIZE,
    }
}

/// Errors returned by the P2P client.
#[derive(Debug, Error)]
pub enum P2pError {
    /// A socket operation failed.
    #[error("p2p io error: {0}")]
    Io(#[from] std::io::Error),
    /// Levin framing rejected the peer bytes.
    #[error("levin framing error: {0}")]
    Levin(#[from] BucketError),
    /// A body could not be encoded or decoded.
    #[error("epee codec error: {0}")]
    Epee(String),
    /// The peer answered with a different network identifier.
    #[error("peer is on another network")]
    WrongNetwork,
    /// The peer closed the connection mid request.
    #[error("peer closed the connection")]
    Closed,
    /// The peer sent a message the client does not expect right now.
    #[error("unexpected peer message: {0}")]
    UnexpectedMessage(String),
    /// The store has no genesis block, so chain sync cannot start.
    #[error("the store has no genesis block; import height 0 before syncing")]
    ChainSeedMissing,
    /// The peer chain response was inconsistent.
    #[error("invalid chain response: {0}")]
    InvalidChain(String),
    /// A block body was structurally invalid.
    #[error("invalid block at height {height}: {reason}")]
    InvalidBlock {
        /// Height being processed.
        height: u64,
        /// Reason reported by the decoder.
        reason: String,
    },
    /// The peer pruned a block the client asked to receive in full.
    #[error("peer returned a pruned block")]
    PrunedBlock,
    /// The local store rejected a block.
    #[error("storage error: {0}")]
    Store(#[from] NodeError),
    /// A peer message did not arrive within the total read deadline.
    #[error("peer did not deliver a complete message within {0:?}")]
    Timeout(Duration),
    /// The configured policy is not allowed on this network.
    #[error("policy error: {0}")]
    Policy(&'static str),
    /// A reorganisation or block conflicts with a consensus checkpoint.
    #[error("checkpoint violation: {0}")]
    Checkpoint(String),
}

fn bucket_body_error(error: cuprate_epee_encoding::Error) -> BucketError {
    BucketError::BodyDecodingError(Box::new(error))
}
/// A list of 32 byte hashes packed into one Epee blob.
///
/// The C++ `KV_SERIALIZE_CONTAINER_POD_AS_BLOB` macro concatenates the raw
/// little endian elements into a single string value, so the whole vector
/// travels as one blob rather than as a sequence of per element strings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashList(pub Vec<Hash32>);

impl From<Vec<Hash32>> for HashList {
    fn from(value: Vec<Hash32>) -> Self {
        Self(value)
    }
}

impl EpeeValue for HashList {
    const MARKER: Marker = Marker {
        inner_marker: cuprate_epee_encoding::InnerMarker::String,
        is_seq: false,
    };
    fn read<B: Buf>(
        r: &mut B,
        marker: &Marker,
        _: EpeeValueLimits,
    ) -> cuprate_epee_encoding::Result<Self> {
        let bytes = Vec::<u8>::read(r, marker, EpeeValueLimits::default())?;
        if bytes.len() % 32 != 0 {
            return Err(cuprate_epee_encoding::Error::Format(
                "hash blob length is not a multiple of 32",
            ));
        }
        Ok(Self(
            bytes
                .chunks_exact(32)
                .map(|chunk| {
                    let mut hash = [0_u8; 32];
                    hash.copy_from_slice(chunk);
                    hash
                })
                .collect(),
        ))
    }

    fn epee_default_value() -> Option<Self> {
        Some(Self::default())
    }

    fn should_write(&self) -> bool {
        !self.0.is_empty()
    }

    fn write<B: BufMut>(self, w: &mut B) -> cuprate_epee_encoding::Result<()> {
        let mut bytes = Vec::with_capacity(self.0.len() * 32);
        for hash in self.0 {
            bytes.extend_from_slice(&hash);
        }
        cuprate_epee_encoding::write_bytes(bytes, w)
    }
}

/// A list of 64 bit weights packed into one Epee blob.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct U64List(pub Vec<u64>);

impl EpeeValue for U64List {
    const MARKER: Marker = Marker {
        inner_marker: cuprate_epee_encoding::InnerMarker::String,
        is_seq: false,
    };

    fn read<B: Buf>(
        r: &mut B,
        marker: &Marker,
        _: EpeeValueLimits,
    ) -> cuprate_epee_encoding::Result<Self> {
        let bytes = Vec::<u8>::read(r, marker, EpeeValueLimits::default())?;
        if bytes.len() % 8 != 0 {
            return Err(cuprate_epee_encoding::Error::Format(
                "weight blob length is not a multiple of 8",
            ));
        }
        Ok(Self(
            bytes
                .chunks_exact(8)
                .map(|chunk| {
                    let mut raw = [0_u8; 8];
                    raw.copy_from_slice(chunk);
                    u64::from_le_bytes(raw)
                })
                .collect(),
        ))
    }

    fn epee_default_value() -> Option<Self> {
        Some(Self::default())
    }

    fn should_write(&self) -> bool {
        !self.0.is_empty()
    }

    fn write<B: BufMut>(self, w: &mut B) -> cuprate_epee_encoding::Result<()> {
        let mut bytes = Vec::with_capacity(self.0.len() * 8);
        for value in self.0 {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        cuprate_epee_encoding::write_bytes(bytes, w)
    }
}

/// The Zephyr Levin command set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZephyrCommand {
    /// `COMMAND_HANDSHAKE`, 1001.
    Handshake,
    /// `COMMAND_TIMED_SYNC`, 1002.
    TimedSync,
    /// `COMMAND_PING`, 1003.
    Ping,
    /// `COMMAND_REQUEST_SUPPORT_FLAGS`, 1007.
    RequestSupportFlags,
    /// `NOTIFY_NEW_BLOCK`, 2001.
    NewBlock,
    /// `NOTIFY_NEW_TRANSACTIONS`, 2002.
    NewTransactions,
    /// `NOTIFY_REQUEST_GET_OBJECTS`, 2003.
    RequestGetObjects,
    /// `NOTIFY_RESPONSE_GET_OBJECTS`, 2004.
    ResponseGetObjects,
    /// `NOTIFY_REQUEST_CHAIN`, 2006.
    RequestChain,
    /// `NOTIFY_RESPONSE_CHAIN_ENTRY`, 2007.
    ResponseChainEntry,
    /// `NOTIFY_NEW_FLUFFY_BLOCK`, 2008.
    NewFluffyBlock,
    /// `NOTIFY_REQUEST_FLUFFY_MISSING_TX`, 2009.
    RequestFluffyMissingTx,
    /// `NOTIFY_GET_TXPOOL_COMPLEMENT`, 2010.
    GetTxPoolComplement,
    /// Any other command id.
    Unknown(u32),
}

impl From<u32> for ZephyrCommand {
    fn from(value: u32) -> Self {
        match value {
            COMMAND_HANDSHAKE_ID => Self::Handshake,
            COMMAND_TIMED_SYNC_ID => Self::TimedSync,
            COMMAND_PING_ID => Self::Ping,
            COMMAND_REQUEST_SUPPORT_FLAGS_ID => Self::RequestSupportFlags,
            NOTIFY_NEW_BLOCK_ID => Self::NewBlock,
            NOTIFY_NEW_TRANSACTIONS_ID => Self::NewTransactions,
            NOTIFY_REQUEST_GET_OBJECTS_ID => Self::RequestGetObjects,
            NOTIFY_RESPONSE_GET_OBJECTS_ID => Self::ResponseGetObjects,
            NOTIFY_REQUEST_CHAIN_ID => Self::RequestChain,
            NOTIFY_RESPONSE_CHAIN_ENTRY_ID => Self::ResponseChainEntry,
            NOTIFY_NEW_FLUFFY_BLOCK_ID => Self::NewFluffyBlock,
            NOTIFY_REQUEST_FLUFFY_MISSING_TX_ID => Self::RequestFluffyMissingTx,
            NOTIFY_GET_TXPOOL_COMPLEMENT_ID => Self::GetTxPoolComplement,
            other => Self::Unknown(other),
        }
    }
}

impl From<ZephyrCommand> for u32 {
    fn from(value: ZephyrCommand) -> Self {
        match value {
            ZephyrCommand::Handshake => COMMAND_HANDSHAKE_ID,
            ZephyrCommand::TimedSync => COMMAND_TIMED_SYNC_ID,
            ZephyrCommand::Ping => COMMAND_PING_ID,
            ZephyrCommand::RequestSupportFlags => COMMAND_REQUEST_SUPPORT_FLAGS_ID,
            ZephyrCommand::NewBlock => NOTIFY_NEW_BLOCK_ID,
            ZephyrCommand::NewTransactions => NOTIFY_NEW_TRANSACTIONS_ID,
            ZephyrCommand::RequestGetObjects => NOTIFY_REQUEST_GET_OBJECTS_ID,
            ZephyrCommand::ResponseGetObjects => NOTIFY_RESPONSE_GET_OBJECTS_ID,
            ZephyrCommand::RequestChain => NOTIFY_REQUEST_CHAIN_ID,
            ZephyrCommand::ResponseChainEntry => NOTIFY_RESPONSE_CHAIN_ENTRY_ID,
            ZephyrCommand::NewFluffyBlock => NOTIFY_NEW_FLUFFY_BLOCK_ID,
            ZephyrCommand::RequestFluffyMissingTx => NOTIFY_REQUEST_FLUFFY_MISSING_TX_ID,
            ZephyrCommand::GetTxPoolComplement => NOTIFY_GET_TXPOOL_COMPLEMENT_ID,
            ZephyrCommand::Unknown(id) => id,
        }
    }
}

impl ZephyrCommand {
    /// Per command bucket limit, `cryptonote_connection_context::get_max_bytes`
    /// in `src/cryptonote_basic/connection_context.cpp`.
    ///
    /// The C++ values above the 100 MB packet ceiling are kept verbatim; the
    /// codec also enforces [`MAX_PACKET_SIZE`] and, before the handshake,
    /// [`MAX_PACKET_SIZE_BEFORE_HANDSHAKE`]. Unknown commands fall back to
    /// the packet ceiling instead of `SIZE_MAX`, so they can never request a
    /// larger allocation than the largest known message.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        match self {
            Self::Handshake | Self::TimedSync => 65_536,
            Self::Ping | Self::RequestSupportFlags => 4_096,
            Self::NewBlock | Self::NewTransactions | Self::ResponseGetObjects => 128 * 1024 * 1024,
            Self::RequestGetObjects => 2 * 1024 * 1024,
            Self::RequestChain => 512 * 1024,
            Self::ResponseChainEntry | Self::NewFluffyBlock | Self::GetTxPoolComplement => {
                4 * 1024 * 1024
            }
            Self::RequestFluffyMissingTx => 1024 * 1024,
            Self::Unknown(_) => MAX_PACKET_SIZE,
        }
    }
}

impl LevinCommand for ZephyrCommand {
    fn bucket_size_limit(&self) -> u64 {
        self.max_bytes().min(MAX_PACKET_SIZE)
    }

    fn is_handshake(&self) -> bool {
        matches!(self, Self::Handshake)
    }
}

/// `basic_node_data`, the identity a peer announces during handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicNodeData {
    /// Network identifier UUID bytes.
    pub network_id: [u8; 16],
    /// Unique peer id, randomly generated per process.
    pub peer_id: u64,
    /// Listening P2P port, zero when the peer does not accept connections.
    pub my_port: u32,
    /// RPC port, optional.
    pub rpc_port: u16,
    /// RPC credits per hash, optional.
    pub rpc_credits_per_hash: u32,
    /// Peer support flags, optional.
    pub support_flags: u32,
}

epee_object!(
    BasicNodeData,
    network_id: [u8; 16],
    peer_id: u64,
    my_port: u32,
    rpc_port: u16 = 0_u16,
    rpc_credits_per_hash: u32 = 0_u32,
    support_flags: u32 = 0_u32,
);

impl BasicNodeData {
    /// Local node data for `network` with the given peer id.
    #[must_use]
    pub fn local(network: Network, peer_id: u64) -> Self {
        Self {
            network_id: network.config().network_id,
            peer_id,
            my_port: 0,
            rpc_port: 0,
            rpc_credits_per_hash: 0,
            support_flags: 0,
        }
    }
}

/// `CORE_SYNC_DATA`, the chain state a peer advertises.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoreSyncData {
    /// Chain height, i.e. the tip height plus one.
    pub current_height: u64,
    /// Low 64 bits of the cumulative difficulty.
    pub cumulative_difficulty: u64,
    /// High 64 bits of the cumulative difficulty.
    pub cumulative_difficulty_top64: u64,
    /// Block id of the peer tip.
    pub top_id: [u8; 32],
    /// Major version of the peer tip.
    pub top_version: u8,
    /// Pruning seed, zero for a full node.
    pub pruning_seed: u32,
}

epee_object!(
    CoreSyncData,
    current_height: u64,
    cumulative_difficulty: u64,
    cumulative_difficulty_top64: u64 = 0_u64,
    top_id: [u8; 32],
    top_version: u8 = 0_u8,
    pruning_seed: u32 = 0_u32,
);

impl CoreSyncData {
    /// Build sync data from a height, tip id, version, and wide cumulative
    /// difficulty.
    #[must_use]
    pub fn new(
        current_height: u64,
        cumulative_difficulty: u128,
        top_id: [u8; 32],
        top_version: u8,
    ) -> Self {
        Self {
            current_height,
            cumulative_difficulty: cumulative_difficulty as u64,
            cumulative_difficulty_top64: (cumulative_difficulty >> 64) as u64,
            top_id,
            top_version,
            pruning_seed: 0,
        }
    }

    /// The 128 bit cumulative difficulty.
    #[must_use]
    pub fn wide_difficulty(&self) -> u128 {
        (u128::from(self.cumulative_difficulty_top64) << 64)
            | u128::from(self.cumulative_difficulty)
    }
}

/// `COMMAND_HANDSHAKE::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRequest {
    /// Local node identity.
    pub node_data: BasicNodeData,
    /// Local chain state.
    pub payload_data: CoreSyncData,
}

epee_object!(
    HandshakeRequest,
    node_data: BasicNodeData,
    payload_data: CoreSyncData,
);

/// `COMMAND_HANDSHAKE::response`.
///
/// `local_peerlist_new` is intentionally absent: the client does not maintain a
/// peer list, and unknown fields are skipped by the Epee reader just as the
/// C++ `KV_SERIALIZE` loader ignores missing ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeResponse {
    /// Remote node identity.
    pub node_data: BasicNodeData,
    /// Remote chain state.
    pub payload_data: CoreSyncData,
}

epee_object!(
    HandshakeResponse,
    node_data: BasicNodeData,
    payload_data: CoreSyncData,
);

/// `COMMAND_TIMED_SYNC::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedSyncRequest {
    /// Local chain state.
    pub payload_data: CoreSyncData,
}

epee_object!(
    TimedSyncRequest,
    payload_data: CoreSyncData,
);

/// `COMMAND_TIMED_SYNC::response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedSyncResponse {
    /// Remote chain state.
    pub payload_data: CoreSyncData,
}

epee_object!(
    TimedSyncResponse,
    payload_data: CoreSyncData,
);

/// `COMMAND_PING::request`, which carries no fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingRequest;

epee_object!(PingRequest,);

/// `COMMAND_PING::response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingResponse {
    /// Status string, `OK` on success.
    pub status: String,
    /// Remote peer id.
    pub peer_id: u64,
}

epee_object!(
    PingResponse,
    status: String,
    peer_id: u64,
);

/// `COMMAND_REQUEST_SUPPORT_FLAGS::request`, which carries no fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SupportFlagsRequest;

epee_object!(SupportFlagsRequest,);

/// `COMMAND_REQUEST_SUPPORT_FLAGS::response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportFlagsResponse {
    /// Peer support flags.
    pub support_flags: u32,
}

epee_object!(
    SupportFlagsResponse,
    support_flags: u32,
);

/// `NOTIFY_REQUEST_CHAIN::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRequest {
    /// Sparse chain history, reverse chronological, genesis last.
    pub block_ids: HashList,
    /// Whether the requester wants pruned blocks.
    pub prune: bool,
}

epee_object!(
    ChainRequest,
    block_ids: HashList,
    prune: bool = false,
);

/// `NOTIFY_RESPONSE_CHAIN_ENTRY::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainResponse {
    /// Height of the first returned block id.
    pub start_height: u64,
    /// Peer chain height.
    pub total_height: u64,
    /// Low 64 bits of the cumulative difficulty.
    pub cumulative_difficulty: u64,
    /// High 64 bits of the cumulative difficulty.
    pub cumulative_difficulty_top64: u64,
    /// Block ids starting at the common ancestor.
    pub m_block_ids: HashList,
    /// Block weights for the returned ids, when the peer provides them.
    pub m_block_weights: U64List,
    /// Serialized first block, when the peer provides it.
    pub first_block: Bytes,
}

epee_object!(
    ChainResponse,
    start_height: u64,
    total_height: u64,
    cumulative_difficulty: u64,
    cumulative_difficulty_top64: u64 = 0_u64,
    m_block_ids: HashList,
    m_block_weights: U64List,
    first_block: Bytes,
);

impl ChainResponse {
    /// The 128 bit cumulative difficulty.
    #[must_use]
    pub fn wide_difficulty(&self) -> u128 {
        (u128::from(self.cumulative_difficulty_top64) << 64)
            | u128::from(self.cumulative_difficulty)
    }
}

/// `NOTIFY_REQUEST_GET_OBJECTS::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetObjectsRequest {
    /// Block ids wanted.
    pub blocks: HashList,
    /// Whether the requester wants pruned blocks.
    pub prune: bool,
}

epee_object!(
    GetObjectsRequest,
    blocks: HashList,
    prune: bool = false,
);

/// `block_complete_entry`, unpruned Zephyr form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockCompleteEntry {
    /// Whether the block is pruned.
    pub pruned: bool,
    /// Serialized block.
    pub block: Bytes,
    /// Serialized block weight, zero for unpruned responses.
    pub block_weight: u64,
    /// Serialized non-coinbase transactions, in block order.
    pub txs: Vec<Bytes>,
}

epee_object!(
    BlockCompleteEntry,
    pruned: bool = false,
    block: Bytes,
    block_weight: u64 = 0_u64,
    txs: Vec<Bytes>,
);

/// `NOTIFY_RESPONSE_GET_OBJECTS::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetObjectsResponse {
    /// Requested blocks.
    pub blocks: Vec<BlockCompleteEntry>,
    /// Ids the peer could not serve.
    pub missed_ids: HashList,
    /// Peer chain height.
    pub current_blockchain_height: u64,
}

epee_object!(
    GetObjectsResponse,
    blocks: Vec<BlockCompleteEntry>,
    missed_ids: HashList,
    current_blockchain_height: u64,
);

/// `NOTIFY_NEW_BLOCK::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBlock {
    /// The block and its transactions.
    pub b: BlockCompleteEntry,
    /// Peer chain height.
    pub current_blockchain_height: u64,
}

epee_object!(
    NewBlock,
    b: BlockCompleteEntry,
    current_blockchain_height: u64,
);

/// `NOTIFY_NEW_TRANSACTIONS::request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTransactions {
    /// Transaction blobs.
    pub txs: Vec<Bytes>,
    /// Dandelion++ fluff flag, defaults to true like the C++ OPT field.
    pub dandelionpp_fluff: bool,
    /// Padding string, named `_` on the wire.
    pub padding: Bytes,
}

epee_object!(
    NewTransactions,
    txs: Vec<Bytes>,
    dandelionpp_fluff: bool = true,
    padding("_"): Bytes,
);

/// A decoded Zephyr Levin message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZephyrMessage {
    /// Handshake request.
    HandshakeRequest(HandshakeRequest),
    /// Handshake response.
    HandshakeResponse(HandshakeResponse),
    /// Timed sync request.
    TimedSyncRequest(TimedSyncRequest),
    /// Timed sync response.
    TimedSyncResponse(TimedSyncResponse),
    /// Ping request.
    PingRequest(PingRequest),
    /// Ping response.
    PingResponse(PingResponse),
    /// Support flags request.
    SupportFlagsRequest(SupportFlagsRequest),
    /// Support flags response.
    SupportFlagsResponse(SupportFlagsResponse),
    /// Chain request.
    RequestChain(ChainRequest),
    /// Chain response.
    ChainResponse(ChainResponse),
    /// Object request.
    RequestObjects(GetObjectsRequest),
    /// Object response.
    GetObjectsResponse(GetObjectsResponse),
    /// A new block notification.
    NewBlock(NewBlock),
    /// A new transaction notification.
    NewTransactions(NewTransactions),
    /// Any other command, kept as the raw body.
    Unknown {
        /// Raw command id.
        command: u32,
        /// Raw body bytes.
        body: Bytes,
    },
}

impl ZephyrMessage {
    /// A short, bounded description used in errors and logs. A message can
    /// carry up to 100 MB of blocks, so its `Debug` output must never be
    /// logged (`ZEPH-RS-22`).
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::HandshakeRequest(_) => "handshake request".to_owned(),
            Self::HandshakeResponse(_) => "handshake response".to_owned(),
            Self::TimedSyncRequest(_) => "timed sync request".to_owned(),
            Self::TimedSyncResponse(_) => "timed sync response".to_owned(),
            Self::PingRequest(_) => "ping request".to_owned(),
            Self::PingResponse(_) => "ping response".to_owned(),
            Self::SupportFlagsRequest(_) => "support flags request".to_owned(),
            Self::SupportFlagsResponse(_) => "support flags response".to_owned(),
            Self::RequestChain(request) => {
                format!("chain request with {} ids", request.block_ids.0.len())
            }
            Self::ChainResponse(response) => {
                format!("chain response with {} ids", response.m_block_ids.0.len())
            }
            Self::RequestObjects(request) => {
                format!("object request for {} blocks", request.blocks.0.len())
            }
            Self::GetObjectsResponse(response) => {
                format!("object response with {} blocks", response.blocks.len())
            }
            Self::NewBlock(_) => "new block notification".to_owned(),
            Self::NewTransactions(notification) => {
                format!("{} new transactions", notification.txs.len())
            }
            Self::Unknown { command, body } => {
                format!("unknown command {command} with {} bytes", body.len())
            }
        }
    }
}

impl LevinBody for ZephyrMessage {
    type Command = ZephyrCommand;

    fn decode_message<B: Buf>(
        body: &mut B,
        ty: MessageType,
        command: Self::Command,
    ) -> Result<Self, BucketError> {
        let message = match (command, ty) {
            (ZephyrCommand::Handshake, MessageType::Request) => {
                Self::HandshakeRequest(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::Handshake, MessageType::Response) => {
                Self::HandshakeResponse(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::TimedSync, MessageType::Request) => {
                Self::TimedSyncRequest(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::TimedSync, MessageType::Response) => {
                Self::TimedSyncResponse(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::Ping, MessageType::Request) => {
                Self::PingRequest(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::Ping, MessageType::Response) => {
                Self::PingResponse(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::RequestSupportFlags, MessageType::Request) => {
                Self::SupportFlagsRequest(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::RequestSupportFlags, MessageType::Response) => {
                Self::SupportFlagsResponse(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::RequestChain, MessageType::Notification) => {
                Self::RequestChain(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::ResponseChainEntry, MessageType::Notification) => {
                Self::ChainResponse(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::RequestGetObjects, MessageType::Notification) => {
                Self::RequestObjects(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::ResponseGetObjects, MessageType::Notification) => {
                Self::GetObjectsResponse(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::NewBlock, MessageType::Notification) => {
                Self::NewBlock(from_bytes(body).map_err(bucket_body_error)?)
            }
            (ZephyrCommand::NewTransactions, MessageType::Notification) => {
                Self::NewTransactions(from_bytes(body).map_err(bucket_body_error)?)
            }
            (command, _) => Self::Unknown {
                command: command.into(),
                body: body.copy_to_bytes(body.remaining()),
            },
        };
        Ok(message)
    }

    fn encode(self, builder: &mut BucketBuilder<Self::Command>) -> Result<(), BucketError> {
        builder.set_return_code(0);
        match self {
            Self::HandshakeRequest(value) => {
                builder.set_message_type(MessageType::Request);
                builder.set_command(ZephyrCommand::Handshake);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::HandshakeResponse(value) => {
                builder.set_message_type(MessageType::Response);
                builder.set_command(ZephyrCommand::Handshake);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::TimedSyncRequest(value) => {
                builder.set_message_type(MessageType::Request);
                builder.set_command(ZephyrCommand::TimedSync);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::TimedSyncResponse(value) => {
                builder.set_message_type(MessageType::Response);
                builder.set_command(ZephyrCommand::TimedSync);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::PingRequest(value) => {
                builder.set_message_type(MessageType::Request);
                builder.set_command(ZephyrCommand::Ping);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::PingResponse(value) => {
                builder.set_message_type(MessageType::Response);
                builder.set_command(ZephyrCommand::Ping);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::SupportFlagsRequest(value) => {
                builder.set_message_type(MessageType::Request);
                builder.set_command(ZephyrCommand::RequestSupportFlags);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::SupportFlagsResponse(value) => {
                builder.set_message_type(MessageType::Response);
                builder.set_command(ZephyrCommand::RequestSupportFlags);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::RequestChain(value) => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::RequestChain);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::ChainResponse(value) => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::ResponseChainEntry);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::RequestObjects(value) => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::RequestGetObjects);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::GetObjectsResponse(value) => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::ResponseGetObjects);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::NewBlock(value) => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::NewBlock);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::NewTransactions(value) => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::NewTransactions);
                builder.set_body(to_bytes(value).map_err(bucket_body_error)?.freeze());
            }
            Self::Unknown { command, body } => {
                builder.set_message_type(MessageType::Notification);
                builder.set_command(ZephyrCommand::from(command));
                builder.set_body(body);
            }
        }
        Ok(())
    }
}

/// A blocking Levin framing helper built on the Cuprate codec.
///
/// The codec is pure state machine code, so it works with any blocking reader
/// and writer; no asynchronous runtime is required.
pub struct LevinFraming {
    decoder: LevinMessageCodec<ZephyrMessage>,
    encoder: LevinMessageCodec<ZephyrMessage>,
    read_buffer: BytesMut,
    write_buffer: BytesMut,
    protocol: Protocol,
}

impl Default for LevinFraming {
    fn default() -> Self {
        Self::new(zephyr_protocol())
    }
}

impl LevinFraming {
    /// Build a framing helper with an explicit protocol configuration.
    #[must_use]
    pub fn new(protocol: Protocol) -> Self {
        Self {
            decoder: LevinMessageCodec::default(),
            encoder: LevinMessageCodec::default(),
            read_buffer: BytesMut::new(),
            write_buffer: BytesMut::new(),
            protocol,
        }
    }

    /// The protocol configuration in use.
    #[must_use]
    pub fn protocol(&self) -> &Protocol {
        &self.protocol
    }

    /// Encode one message into a fresh byte buffer, header included.
    pub fn encode(&mut self, message: ZephyrMessage) -> Result<Bytes, P2pError> {
        self.write_buffer.clear();
        self.encoder
            .encode(LevinMessage::Body(message), &mut self.write_buffer)?;
        Ok(self.write_buffer.split().freeze())
    }

    /// Feed `bytes` into the decoder and return one message when complete.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<ZephyrMessage>, P2pError> {
        self.read_buffer.extend_from_slice(bytes);
        Ok(self.decoder.decode(&mut self.read_buffer)?)
    }

    /// Read one message from `source`.
    pub fn read(&mut self, source: &mut impl Read) -> Result<ZephyrMessage, P2pError> {
        let mut chunk = [0_u8; 4096];
        loop {
            if let Some(message) = self.decoder.decode(&mut self.read_buffer)? {
                return Ok(message);
            }
            let read = source.read(&mut chunk)?;
            if read == 0 {
                return Err(P2pError::Closed);
            }
            self.read_buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// Read one message from `stream` within a total wall-clock deadline.
    ///
    /// The socket read timeout only bounds a single `read` call, so a peer
    /// trickling one byte per timeout could hold a request open forever
    /// (`ZEPH-RS-22`). The remaining budget is re-applied before every read
    /// and the call fails with [`P2pError::Timeout`] once it is spent.
    pub fn read_with_deadline(
        &mut self,
        stream: &mut TcpStream,
        budget: Duration,
    ) -> Result<ZephyrMessage, P2pError> {
        let started = Instant::now();
        let mut chunk = [0_u8; 4096];
        loop {
            if let Some(message) = self.decoder.decode(&mut self.read_buffer)? {
                return Ok(message);
            }
            let remaining = budget
                .checked_sub(started.elapsed())
                .filter(|remaining| !remaining.is_zero())
                .ok_or(P2pError::Timeout(budget))?;
            stream.set_read_timeout(Some(remaining))?;
            let read = match stream.read(&mut chunk) {
                Ok(read) => read,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(P2pError::Timeout(budget));
                }
                Err(error) => return Err(error.into()),
            };
            if read == 0 {
                return Err(P2pError::Closed);
            }
            self.read_buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// Write one message to `sink`.
    pub fn write(&mut self, sink: &mut impl Write, message: ZephyrMessage) -> Result<(), P2pError> {
        let bytes = self.encode(message)?;
        sink.write_all(&bytes)?;
        sink.flush()?;
        Ok(())
    }
}

/// The size of a Levin bucket header.
pub const LEVIN_HEADER_SIZE: usize = HEADER_SIZE;
/// The flags of a request bucket.
pub const LEVIN_REQUEST_FLAGS: u32 = Flags::REQUEST.bits();
/// The flags of a response bucket.
pub const LEVIN_RESPONSE_FLAGS: u32 = Flags::RESPONSE.bits();

/// A locally known chain state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainState {
    /// Chain height, i.e. tip height plus one.
    pub height: u64,
    /// Tip block id.
    pub top_id: Hash32,
    /// Tip major version.
    pub top_version: u8,
    /// Cumulative difficulty at the tip.
    pub cumulative_difficulty: u128,
}

impl ChainState {
    /// Read the local chain state from a store.
    pub fn from_store(store: &NodeStore) -> Result<Self, NodeError> {
        let Some((height, hash)) = store.tip()? else {
            return Ok(Self::default());
        };
        let meta = store.height_meta(height)?;
        let cumulative = store.cumulative_difficulty(height)?.unwrap_or_default();
        Ok(Self {
            height: height + 1,
            top_id: hash,
            top_version: meta.map_or(0, |meta| meta.major_version),
            cumulative_difficulty: cumulative,
        })
    }

    /// Convert to the wire payload.
    #[must_use]
    pub fn payload(&self) -> CoreSyncData {
        CoreSyncData::new(
            self.height,
            self.cumulative_difficulty,
            self.top_id,
            self.top_version,
        )
    }
}

/// What a peer announced during handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// Remote peer id.
    pub peer_id: u64,
    /// Remote listening port.
    pub my_port: u32,
    /// Remote RPC port.
    pub rpc_port: u16,
    /// Remote support flags.
    pub support_flags: u32,
    /// Remote network identifier.
    pub network_id: [u8; 16],
    /// Remote chain state.
    pub payload: CoreSyncData,
}

/// The result of one sync round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// Peer chain height seen at the start of the round.
    pub peer_height: u64,
    /// Height of the common ancestor.
    pub start_height: u64,
    /// Number of blocks committed.
    pub blocks_committed: u64,
    /// New tip after the round.
    pub tip: Option<(u64, Hash32)>,
    /// Number of local blocks removed by a reorganisation to a heavier chain.
    pub blocks_popped: u64,
    /// Whether proof of work was verified for every committed block. False
    /// in builds without a RandomX backend; callers must surface it.
    pub pow_checked: bool,
}

/// A connected Zephyr Levin peer.
pub struct LevinClient {
    stream: TcpStream,
    framing: LevinFraming,
    network: Network,
    peer: PeerInfo,
    local: ChainState,
    fixed_difficulty: Option<u64>,
    pow: Option<SharedPowVerifier>,
    checkpoints: Checkpoints,
    local_peer_id: u64,
    read_deadline: Duration,
}

/// Total wall-clock budget for one peer message. A full
/// `NOTIFY_RESPONSE_GET_OBJECTS` is capped at 100 MB, so the budget leaves
/// room for a slow but honest peer while bounding a Slowloris peer.
pub const DEFAULT_MESSAGE_DEADLINE: Duration = Duration::from_secs(120);

impl LevinClient {
    /// Connect to `address`, complete the handshake, and return the client.
    ///
    /// `address` is a `host:port` pair, exactly what `--add-exclusive-node`
    /// accepts. The handshake rejects peers whose network identifier does not
    /// match `network`.
    pub fn connect(
        address: &str,
        network: Network,
        local: ChainState,
        timeout: Duration,
    ) -> Result<Self, P2pError> {
        let stream = connect_with_timeout(address, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.set_nodelay(true)?;
        let read_deadline = timeout.max(DEFAULT_MESSAGE_DEADLINE);
        let mut client = Self {
            stream,
            framing: LevinFraming::default(),
            network,
            peer: PeerInfo {
                peer_id: 0,
                my_port: 0,
                rpc_port: 0,
                support_flags: 0,
                network_id: network.config().network_id,
                payload: CoreSyncData::default(),
            },
            local,
            fixed_difficulty: None,
            pow: None,
            checkpoints: Checkpoints::for_network(network),
            local_peer_id: random_peer_id(),
            read_deadline,
        };
        client.handshake(local)?;
        Ok(client)
    }

    /// Use a fixed difficulty instead of the LWMA retarget when committing
    /// synced blocks, mirroring `zephyrd --fixed-difficulty`.
    ///
    /// Only test networks may use it (`ZR-25`): [`Self::sync`] refuses to
    /// run on mainnet with a fixed difficulty.
    #[must_use]
    pub fn with_fixed_difficulty(mut self, difficulty: Option<u64>) -> Self {
        self.fixed_difficulty = difficulty;
        self
    }

    /// Install the proof of work backend used for every synced block
    /// (`ZR-14`). With the `pow-verify` feature a client without a backend
    /// rejects every block instead of skipping the check.
    #[must_use]
    pub fn with_pow(mut self, pow: SharedPowVerifier) -> Self {
        self.pow = Some(pow);
        self
    }

    /// Replace the consensus checkpoints (by default the hardcoded table of
    /// the network). `zephyrd-rs` passes the table merged with the mainnet
    /// `checkpoints.json`.
    #[must_use]
    pub fn with_checkpoints(mut self, checkpoints: Checkpoints) -> Self {
        self.checkpoints = checkpoints;
        self
    }

    /// Override the total wall-clock budget for one peer message.
    #[must_use]
    pub fn with_message_deadline(mut self, deadline: Duration) -> Self {
        self.read_deadline = deadline;
        self
    }

    /// Whether blocks committed by this client have verified proof of work.
    #[must_use]
    pub fn verifies_pow(&self) -> bool {
        cfg!(feature = "pow-verify") && self.pow.is_some()
    }

    /// The peer information learned during the handshake.
    #[must_use]
    pub fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    /// The negotiated network.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The underlying stream, for timeout adjustments.
    pub fn stream_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    fn handshake(&mut self, local: ChainState) -> Result<(), P2pError> {
        let request = HandshakeRequest {
            node_data: BasicNodeData::local(self.network, self.local_peer_id),
            payload_data: local.payload(),
        };
        self.send(ZephyrMessage::HandshakeRequest(request))?;
        match self.next_message()? {
            ZephyrMessage::HandshakeResponse(response) => {
                if response.node_data.network_id != self.network.config().network_id {
                    return Err(P2pError::WrongNetwork);
                }
                self.peer = PeerInfo {
                    peer_id: response.node_data.peer_id,
                    my_port: response.node_data.my_port,
                    rpc_port: response.node_data.rpc_port,
                    support_flags: response.node_data.support_flags,
                    network_id: response.node_data.network_id,
                    payload: response.payload_data,
                };
                Ok(())
            }
            other => Err(P2pError::UnexpectedMessage(other.describe())),
        }
    }

    /// Send `COMMAND_TIMED_SYNC`.
    pub fn timed_sync(&mut self, local: ChainState) -> Result<CoreSyncData, P2pError> {
        let request = TimedSyncRequest {
            payload_data: local.payload(),
        };
        self.send(ZephyrMessage::TimedSyncRequest(request))?;
        match self.next_message()? {
            ZephyrMessage::TimedSyncResponse(response) => {
                self.peer.payload = response.payload_data.clone();
                Ok(response.payload_data)
            }
            other => Err(P2pError::UnexpectedMessage(other.describe())),
        }
    }

    /// Send `COMMAND_PING`.
    pub fn ping(&mut self) -> Result<PingResponse, P2pError> {
        self.send(ZephyrMessage::PingRequest(PingRequest))?;
        match self.next_message()? {
            ZephyrMessage::PingResponse(response) => Ok(response),
            other => Err(P2pError::UnexpectedMessage(other.describe())),
        }
    }

    /// Request the peer chain after the sparse history in `block_ids`.
    pub fn request_chain(&mut self, block_ids: Vec<Hash32>) -> Result<ChainResponse, P2pError> {
        if block_ids.is_empty() {
            return Err(P2pError::ChainSeedMissing);
        }
        let request = ChainRequest {
            block_ids: HashList(block_ids),
            prune: false,
        };
        self.send(ZephyrMessage::RequestChain(request))?;
        match self.next_message()? {
            ZephyrMessage::ChainResponse(response) => Ok(response),
            other => Err(P2pError::UnexpectedMessage(other.describe())),
        }
    }

    /// Request full blocks by id.
    pub fn request_objects(&mut self, hashes: Vec<Hash32>) -> Result<GetObjectsResponse, P2pError> {
        let request = GetObjectsRequest {
            blocks: HashList(hashes),
            prune: false,
        };
        self.send(ZephyrMessage::RequestObjects(request))?;
        match self.next_message()? {
            ZephyrMessage::GetObjectsResponse(response) => Ok(response),
            other => Err(P2pError::UnexpectedMessage(other.describe())),
        }
    }

    /// Run shadow sync rounds against the connected peer.
    ///
    /// Each round asks for the sparse chain history, then downloads the
    /// missing blocks in chunks of [`BLOCKS_PER_CHUNK`] and commits each block
    /// once it passes the full production validator
    /// ([`ValidatorConfig::for_network`]). Rounds repeat until the local
    /// chain reaches the peer chain or `max_blocks` blocks have been
    /// committed.
    ///
    /// When the peer's common ancestor is below the local tip and the peer
    /// advertises more cumulative difficulty, the client reorganises the way
    /// `Blockchain::switch_to_alternative_blockchain` does (`ZR-13` /
    /// `ZEPH-RS-12`): it downloads the alternative blocks, pops the local
    /// blocks above the ancestor, validates and commits the alternative
    /// chain, and keeps it only if it really carries more cumulative
    /// difficulty. Any failure pops the alternative blocks again and restores
    /// the original chain, so a lying peer can never leave the store on a
    /// worse or invalid chain.
    pub fn sync(&mut self, store: &NodeStore, max_blocks: usize) -> Result<SyncReport, P2pError> {
        if self.fixed_difficulty.is_some() && self.network == Network::Mainnet {
            return Err(P2pError::Policy(
                "a fixed difficulty is only allowed on test networks",
            ));
        }
        if store.tip()?.is_none() {
            store.seed_genesis(self.network)?;
        }
        let peer_height = self.peer.payload.current_height;
        let peer_difficulty = self.peer.payload.wide_difficulty();
        let local = ChainState::from_store(store)?;
        let mut report = SyncReport {
            peer_height,
            start_height: local.height.saturating_sub(1),
            blocks_committed: 0,
            tip: store.tip()?,
            blocks_popped: 0,
            pow_checked: self.verifies_pow(),
        };
        let mut remaining = max_blocks;
        loop {
            let local = ChainState::from_store(store)?;
            let behind =
                local.height < peer_height || peer_difficulty > local.cumulative_difficulty;
            if !behind || remaining == 0 {
                break;
            }
            let history = store.short_chain_history()?;
            let chain = self.request_chain(history)?;
            validate_chain_response(&chain)?;
            let ancestor = chain.m_block_ids.0[0];
            let ancestor_height = store
                .height_of_hash(&ancestor)?
                .ok_or_else(|| P2pError::InvalidChain("ancestor block is unknown".to_owned()))?;
            if ancestor_height != chain.start_height {
                return Err(P2pError::InvalidChain(format!(
                    "start height {} does not match ancestor height {ancestor_height}",
                    chain.start_height
                )));
            }
            report.start_height = ancestor_height;
            let wanted: Vec<Hash32> = chain.m_block_ids.0[1..]
                .iter()
                .take(remaining)
                .copied()
                .collect();
            if wanted.is_empty() {
                break;
            }
            let tip_height = local.height.saturating_sub(1);
            let committed = if ancestor_height < tip_height {
                if chain.wide_difficulty() <= local.cumulative_difficulty {
                    // A lighter or equal fork: nothing to adopt.
                    break;
                }
                // `is_alternative_block_allowed`: the first replaced block
                // must lie above the highest checkpoint the local chain has
                // reached, so no amount of work rolls a checkpoint back.
                if !self
                    .checkpoints
                    .is_alternative_block_allowed(local.height, ancestor_height + 1)
                {
                    return Err(P2pError::Checkpoint(format!(
                        "refusing a reorganisation from height {} at or below checkpoint {}",
                        ancestor_height + 1,
                        self.checkpoints
                            .highest_reached(local.height)
                            .unwrap_or_default()
                    )));
                }
                let (popped, committed) =
                    self.reorganize(store, ancestor_height, &wanted, local.cumulative_difficulty)?;
                report.blocks_popped += popped;
                committed
            } else {
                let mut committed = 0_u64;
                for chunk in wanted.chunks(BLOCKS_PER_CHUNK) {
                    for (expected, entry) in self.fetch_blocks(chunk)? {
                        self.commit_entry(store, expected, entry)?;
                        committed += 1;
                    }
                }
                committed
            };
            report.blocks_committed += committed;
            remaining = remaining.saturating_sub(committed as usize);
            if committed == 0 {
                break;
            }
        }
        report.tip = store.tip()?;
        self.local = ChainState::from_store(store)?;
        Ok(report)
    }

    /// Download `ids` with one `NOTIFY_REQUEST_GET_OBJECTS` round and pair
    /// every returned entry with the id it must hash to.
    fn fetch_blocks(
        &mut self,
        ids: &[Hash32],
    ) -> Result<Vec<(Hash32, BlockCompleteEntry)>, P2pError> {
        let response = self.request_objects(ids.to_vec())?;
        if response.blocks.len() > ids.len() {
            return Err(P2pError::InvalidChain(format!(
                "peer returned {} blocks for {} requested ids",
                response.blocks.len(),
                ids.len()
            )));
        }
        if !response.missed_ids.0.is_empty() {
            return Err(P2pError::InvalidChain(format!(
                "peer missed {} requested blocks",
                response.missed_ids.0.len()
            )));
        }
        if response.blocks.len() != ids.len() {
            return Err(P2pError::InvalidChain(format!(
                "peer returned fewer blocks than requested ({} of {})",
                response.blocks.len(),
                ids.len()
            )));
        }
        Ok(ids.iter().copied().zip(response.blocks).collect())
    }

    /// Switch to the alternative chain after `ancestor_height`.
    ///
    /// Returns the number of popped and committed blocks. On any failure the
    /// store is restored to the original chain before the error is returned.
    fn reorganize(
        &mut self,
        store: &NodeStore,
        ancestor_height: u64,
        wanted: &[Hash32],
        local_difficulty: u128,
    ) -> Result<(u64, u64), P2pError> {
        // Download the alternative chain under a strict total byte cap and
        // reject mismatched block ids as each chunk arrives.
        const MAX_REORG_BYTES: usize = 64 * 1024 * 1024;
        let mut alternative = Vec::with_capacity(wanted.len().min(4096));
        let mut total_bytes = 0usize;
        for chunk in wanted.chunks(BLOCKS_PER_CHUNK) {
            let fetched = self.fetch_blocks(chunk)?;
            for (expected, entry) in fetched {
                let entry_bytes = entry.block.len().saturating_add(
                    entry
                        .txs
                        .iter()
                        .map(Bytes::len)
                        .fold(0usize, usize::saturating_add),
                );
                total_bytes = total_bytes.saturating_add(entry_bytes);
                if total_bytes > MAX_REORG_BYTES {
                    return Err(P2pError::InvalidChain(format!(
                        "reorganisation candidate exceeds {MAX_REORG_BYTES} byte cap"
                    )));
                }
                let block = Block::from_bytes(&entry.block).map_err(|error| {
                    P2pError::InvalidChain(format!("invalid reorg candidate block: {error}"))
                })?;
                if block.id() != expected {
                    return Err(P2pError::InvalidChain(
                        "reorg candidate block id mismatch".to_string(),
                    ));
                }
                alternative.push((expected, entry));
            }
        }
        // Like `handle_alternative_block`, check every candidate block's
        // linkage, retarget, and proof of work, and the real cumulative
        // difficulty of the candidate chain, before a single local block is
        // popped.
        self.verify_alternative_chain(store, ancestor_height, &alternative, local_difficulty)?;
        let tip_height = store.tip()?.map_or(0, |(height, _)| height);
        let mut saved = Vec::new();
        for height in ancestor_height + 1..=tip_height {
            saved.push(
                store
                    .block_record(height)?
                    .ok_or_else(|| NodeError::NotFound(format!("block {height}")))?,
            );
        }
        let popped = store.pop_blocks(ancestor_height)?.len() as u64;

        let mut committed = 0_u64;
        let mut failure = None;
        for (expected, entry) in alternative {
            match self.commit_entry(store, expected, entry) {
                Ok(()) => committed += 1,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        if failure.is_none() {
            let new_difficulty = ChainState::from_store(store)?.cumulative_difficulty;
            if new_difficulty <= local_difficulty {
                failure = Some(P2pError::InvalidChain(format!(
                    "alternative chain carries {new_difficulty} cumulative difficulty, \
                     not more than the local {local_difficulty}"
                )));
            }
        }
        if let Some(error) = failure {
            store.pop_blocks(ancestor_height)?;
            for record in &saved {
                store.commit_block(record)?;
            }
            return Err(error);
        }
        Ok((popped, committed))
    }

    /// Pre-checks an alternative chain that forks after `ancestor_height`
    /// without touching the store.
    ///
    /// For each candidate block, in order: the id matches the requested one,
    /// the block links to its predecessor on the candidate chain, the
    /// difficulty is the retarget over the candidate chain (stored blocks up
    /// to the ancestor, candidate blocks above it), and, with the
    /// `pow-verify` feature, the proof of work meets that difficulty. The
    /// RandomX seed of a candidate block is resolved on the candidate chain:
    /// a seed height above the ancestor is a candidate block
    /// (`get_altblock_longhash`). Finally the candidate chain must carry more
    /// cumulative difficulty than `local_difficulty`.
    fn verify_alternative_chain(
        &self,
        store: &NodeStore,
        ancestor_height: u64,
        alternative: &[(Hash32, BlockCompleteEntry)],
        local_difficulty: u128,
    ) -> Result<(), P2pError> {
        let pow = if cfg!(feature = "pow-verify") {
            Some(self.pow.as_ref().ok_or_else(|| {
                P2pError::InvalidChain(
                    "proof of work verification is enabled but no backend is installed".to_owned(),
                )
            })?)
        } else {
            None
        };
        let fixed_schedule = !schedule(self.network).forks.is_empty();
        // Retarget window entries, oldest first, starting at `window_base`.
        let window_base = difficulty_window_start(ancestor_height + 1, DIFFICULTY_BLOCKS_COUNT);
        let mut timestamps = Vec::new();
        let mut cumulative = Vec::new();
        if window_base <= ancestor_height {
            for meta in store.meta_range(window_base, ancestor_height)? {
                timestamps.push(meta.timestamp);
                cumulative.push(meta.cumulative_difficulty);
            }
        }
        let mut cumulative_difficulty = store
            .cumulative_difficulty(ancestor_height)?
            .ok_or_else(|| NodeError::NotFound(format!("block {ancestor_height}")))?;
        let mut previous = store.get_block_hash(ancestor_height)?;
        // `next_block_version` on a network without a static schedule reads
        // the version of the parent block.
        let mut previous_version = store
            .height_meta(ancestor_height)?
            .map_or(1, |meta| meta.major_version.max(1));
        for (index, (expected, entry)) in alternative.iter().enumerate() {
            let height = ancestor_height + 1 + index as u64;
            let invalid = |reason: String| P2pError::InvalidBlock { height, reason };
            let block = Block::from_bytes(&entry.block)
                .map_err(|error| P2pError::Epee(error.to_string()))?;
            if block.id() != *expected {
                return Err(invalid(
                    "alternative block id does not match the requested id".to_owned(),
                ));
            }
            if block.header.prev_id != previous {
                return Err(invalid(
                    "alternative block does not link to its predecessor".to_owned(),
                ));
            }
            if let Some(reason) = self.checkpoints.mismatch(height, expected) {
                return Err(P2pError::Checkpoint(reason));
            }
            let hf_version = if fixed_schedule {
                fork_version_for_height(self.network, height)
            } else {
                previous_version
            };
            let difficulty = match self.fixed_difficulty {
                Some(fixed) => fixed,
                None => {
                    let offset =
                        difficulty_window_start(height, difficulty_blocks_count(hf_version));
                    if offset >= height {
                        1
                    } else {
                        let start = (offset - window_base) as usize;
                        next_difficulty_for_window(
                            &timestamps[start..],
                            &cumulative[start..],
                            hf_version,
                        )
                    }
                }
            };
            if let Some(pow) = pow {
                let hashing_blob = block.hashing_blob();
                let result = match pow.seed_height(height) {
                    Some(seed_height) => {
                        let seed = if seed_height <= ancestor_height {
                            store.get_block_hash(seed_height)?
                        } else {
                            alternative[(seed_height - ancestor_height - 1) as usize].0
                        };
                        pow.verify_with_seed(&hashing_blob, difficulty, height, &seed)
                    }
                    None => pow.verify(&hashing_blob, difficulty, height),
                };
                result.map_err(|error| {
                    invalid(format!(
                        "alternative block fails proof of work before reorganisation: {error}"
                    ))
                })?;
            }
            cumulative_difficulty = cumulative_difficulty
                .checked_add(u128::from(difficulty))
                .ok_or_else(|| invalid("cumulative difficulty overflow".to_owned()))?;
            timestamps.push(block.header.timestamp);
            cumulative.push(cumulative_difficulty);
            previous = *expected;
            previous_version = block.header.major_version.max(1);
        }
        if cumulative_difficulty <= local_difficulty {
            return Err(P2pError::InvalidChain(format!(
                "alternative chain carries {cumulative_difficulty} cumulative difficulty, \
                 not more than the local {local_difficulty}"
            )));
        }
        Ok(())
    }

    fn commit_entry(
        &mut self,
        store: &NodeStore,
        expected: Hash32,
        entry: BlockCompleteEntry,
    ) -> Result<(), P2pError> {
        if entry.pruned {
            return Err(P2pError::PrunedBlock);
        }
        let committer = BlockCommitter {
            network: self.network,
            fixed_difficulty: self.fixed_difficulty,
            pow: self.pow.clone(),
            trusted_import: false,
            checkpoints: self.checkpoints.clone(),
        };
        let record = committer.prepare(store, Some(expected), &entry.block, &entry.txs)?;
        store.commit_block(&record)?;
        Ok(())
    }

    /// Read the next message, answering the housekeeping requests a C++
    /// `zephyrd` peer sends on an established connection.
    ///
    /// The reference node pings peers, asks for support flags when a peer
    /// advertises none, sends periodic timed sync requests, and relays new
    /// block and transaction notifications. None of those belong to the
    /// caller's request/response exchange, so they are handled here or
    /// dropped.
    fn next_message(&mut self) -> Result<ZephyrMessage, P2pError> {
        for _ in 0..64 {
            match self.recv()? {
                ZephyrMessage::PingRequest(_) => {
                    // `COMMAND_PING` answers with the responder's own peer id;
                    // echoing the remote id trips its self connection check.
                    let response = PingResponse {
                        status: "OK".to_owned(),
                        peer_id: self.local_peer_id,
                    };
                    self.send(ZephyrMessage::PingResponse(response))?;
                }
                ZephyrMessage::SupportFlagsRequest(_) => {
                    self.send(ZephyrMessage::SupportFlagsResponse(SupportFlagsResponse {
                        support_flags: LOCAL_SUPPORT_FLAGS,
                    }))?;
                }
                ZephyrMessage::TimedSyncRequest(_) => {
                    self.send(ZephyrMessage::TimedSyncResponse(TimedSyncResponse {
                        payload_data: self.local.payload(),
                    }))?;
                }
                ZephyrMessage::NewBlock(_) | ZephyrMessage::NewTransactions(_) => {}
                other => return Ok(other),
            }
        }
        Err(P2pError::UnexpectedMessage(
            "peer sent only housekeeping messages".to_owned(),
        ))
    }

    fn send(&mut self, message: ZephyrMessage) -> Result<(), P2pError> {
        let bytes = self.framing.encode(message)?;
        self.stream.write_all(&bytes)?;
        self.stream.flush()?;
        Ok(())
    }

    fn recv(&mut self) -> Result<ZephyrMessage, P2pError> {
        let deadline = self.read_deadline;
        self.framing.read_with_deadline(&mut self.stream, deadline)
    }
}

/// Validates one block against the store tip with the production consensus
/// policy and builds its [`BlockRecord`].
///
/// This is the single block path shared by Levin sync (`LevinClient`) and
/// the `blockchain.raw` bootstrap import, so both apply exactly the same
/// rules. `trusted_import` relaxes only the proof of work and the RingCT
/// cryptography (see [`ValidatorConfig::trusted_import`]).
#[derive(Clone)]
pub struct BlockCommitter {
    /// Network whose consensus rules apply.
    pub network: Network,
    /// Fixed difficulty, test networks only.
    pub fixed_difficulty: Option<u64>,
    /// Proof of work backend, consulted in `pow-verify` builds.
    pub pow: Option<SharedPowVerifier>,
    /// Skip the proof of work and RingCT cryptography of a trusted local
    /// bootstrap file.
    pub trusted_import: bool,
    /// Consensus checkpoints every block must match. Checkpoints apply to a
    /// trusted import as well.
    pub checkpoints: Checkpoints,
}

impl core::fmt::Debug for BlockCommitter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockCommitter")
            .field("network", &self.network)
            .field("fixed_difficulty", &self.fixed_difficulty)
            .field("pow", &self.pow.is_some())
            .field("trusted_import", &self.trusted_import)
            .field("checkpoints", &self.checkpoints.len())
            .finish()
    }
}

impl BlockCommitter {
    /// Validate one block on top of the store tip and build the record that
    /// [`NodeStore::commit_block`] stores, without writing anything.
    ///
    /// `expected` is the id the block must hash to, when the caller knows
    /// it. `tx_blobs` are the non-coinbase transaction blobs in block order.
    pub fn prepare<B: AsRef<[u8]>>(
        &self,
        store: &NodeStore,
        expected: Option<Hash32>,
        block_blob: &[u8],
        tx_blobs: &[B],
    ) -> Result<BlockRecord, P2pError> {
        let parent = match store.tip()? {
            Some((height, hash)) => {
                let meta = store.height_meta(height)?;
                Some(ChainLink {
                    height,
                    hash,
                    timestamp: meta.map_or(0, |meta| meta.timestamp),
                    cumulative_difficulty: store.cumulative_difficulty(height)?.unwrap_or_default(),
                })
            }
            None => None,
        };
        let parent_hash = parent.map_or([0_u8; 32], |parent| parent.hash);
        let height = parent.map_or(1, |parent| parent.height.saturating_add(1));
        let invalid = |reason: String| P2pError::InvalidBlock { height, reason };
        let block =
            Block::from_bytes(block_blob).map_err(|error| P2pError::Epee(error.to_string()))?;
        let id = block.id();
        if let Some(expected) = expected {
            if id != expected {
                return Err(invalid(format!(
                    "block id {} does not match requested {}",
                    to_hex(&id),
                    to_hex(&expected)
                )));
            }
        }
        if block.header.prev_id != parent_hash {
            return Err(invalid(
                "previous id does not match the local tip".to_owned(),
            ));
        }
        if tx_blobs.len() != block.tx_hashes.len() {
            return Err(invalid(format!(
                "block carries {} transactions, expected {}",
                tx_blobs.len(),
                block.tx_hashes.len()
            )));
        }
        let mut transactions = Vec::with_capacity(tx_blobs.len());
        let mut transaction_map = HashMap::with_capacity(tx_blobs.len());
        let mut referenced_pricing = HashMap::new();
        // `handle_block_to_main_chain`: the cumulative block weight starts at
        // `get_transaction_weight(miner_tx)` and adds
        // `get_transaction_weight(tx, blob.size())` for every transaction,
        // blob size plus the Bulletproof clawback, never the bare blob sizes.
        let weight_error =
            |error: zephyr_primitives::WeightError| invalid(format!("block weight: {error}"));
        let mut block_weight = block.miner_tx.serialized_weight().map_err(weight_error)?;
        for (blob, hash) in tx_blobs.iter().zip(block.tx_hashes.iter()) {
            let blob = blob.as_ref();
            let transaction =
                Transaction::from_bytes(blob).map_err(|error| P2pError::Epee(error.to_string()))?;
            if transaction.hash() != *hash {
                return Err(invalid(format!(
                    "transaction {} does not hash to its id",
                    to_hex(hash)
                )));
            }
            // `ZEPH-RS-03`: the referenced record is resolved for every
            // transaction that names one or moves between assets, never only
            // for `is_conversion()` (which needs both amounts non-zero).
            let reference = transaction.prefix.pricing_record_height;
            if (reference != 0 || moves_between_assets(&transaction))
                && !referenced_pricing.contains_key(&reference)
            {
                if let Some(pricing_record) = store.pricing_record(reference)? {
                    referenced_pricing.insert(reference, pricing_record);
                }
            }
            let tx_weight = transaction.weight(blob.len()).map_err(weight_error)?;
            block_weight = block_weight
                .checked_add(tx_weight)
                .ok_or_else(|| weight_error(zephyr_primitives::WeightError::Overflow))?;
            transaction_map.insert(*hash, transaction);
            transactions.push((*hash, blob.to_vec()));
        }

        let next_version = next_block_version(store, self.network)?;
        let difficulty = next_difficulty_for_store(store, self.fixed_difficulty, next_version)?;
        let recent_timestamps = store.recent_timestamps(TIMESTAMP_CHECK_WINDOW)?;
        let pricing_history = store.pricing_history(900)?;
        let parent_reserve = match parent {
            Some(parent) => store.reserve_snapshot(parent.height)?,
            None => None,
        };
        let supply = parent_reserve.as_ref().map(|snapshot| snapshot.supply);
        // `get_block_reward` from the emission curve; the coinbase output sum
        // mixes miner reward, fees, and yield outputs and is not the base
        // reward (`ZEPH-RS-11`).
        //
        // The median is `m_current_block_cumul_weight_median` as
        // `update_next_cumulative_weight_limit` leaves it after the parent:
        // the short term median of the last 100 block weights, bounded by the
        // long term median of the last 100000 long term weights once the
        // chain is that long, and never below the full reward zone.
        let weight_limits = block_weight_limits_for_store(store)?;
        let base_reward = match &parent_reserve {
            Some(snapshot) => Some(
                block_reward(
                    weight_limits.median,
                    block_weight,
                    snapshot.already_generated_coins,
                )
                .ok_or_else(|| {
                    invalid(format!(
                        "block weight {block_weight} exceeds the limit {}",
                        weight_limits.limit
                    ))
                })?,
            ),
            None => None,
        };

        let mut config = ValidatorConfig::for_network(self.network);
        config.fixed_difficulty = Some(difficulty);
        config.trusted_import = self.trusted_import;
        config.checkpoints = self.checkpoints.clone();
        if schedule(self.network).forks.is_empty() {
            // Only a network without a static schedule (fakechain) takes its
            // hard fork version from the block itself (`ZR-25`).
            config.hf_override = Some(block.header.major_version);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let context = ValidationContext {
            height,
            parent,
            recent_timestamps: &recent_timestamps,
            pricing_history: &pricing_history,
            referenced_pricing: &referenced_pricing,
            supply: supply.as_ref(),
            transactions: &transaction_map,
            base_reward,
            block_weight,
            now: Some(now),
            ledger: Some(store),
        };
        let mut validator = BlockValidator::new(config);
        if let Some(pow) = &self.pow {
            validator = validator.with_shared_pow(SharedPowVerifier::clone(pow));
        }
        let validated = validator
            .validate_block(&block, &context)
            .map_err(|error| invalid(error.to_string()))?;

        let mut record = BlockRecord::new(height, id);
        record.prev_hash = block.header.prev_id;
        record.header_blob = block.header.to_bytes();
        record.block_blob = Some(block_blob.to_vec());
        record.timestamp = block.header.timestamp;
        record.major_version = block.header.major_version;
        record.minor_version = block.header.minor_version;
        record.nonce = block.header.nonce;
        record.difficulty = validated.difficulty;
        record.cumulative_difficulty = validated.cumulative_difficulty;
        record.reward = coinbase_reward(&block);
        record.block_weight = block_weight;
        // `get_next_long_term_block_weight`, evaluated against the same
        // parent chain as the median above, as `add_block` stores it.
        record.long_term_weight = Some(weight_limits.next_long_term_block_weight(block_weight));
        record.pricing_record = Some(block.header.pricing_record.clone());
        record.tx_hashes = block.tx_hashes.clone();
        record.transactions = transactions;
        record.reserve = match (
            validated.reserve_state.as_ref(),
            &parent_reserve,
            base_reward,
        ) {
            (Some(supply), Some(parent), Some(base_reward)) => {
                let mut generated = base_reward;
                if height == HF_VERSION_V11_FORK_HEIGHT {
                    generated = generated.saturating_add(UNAUDITABLE_ZEPH_AMOUNT);
                }
                let already_generated_coins =
                    next_generated_coins(parent.already_generated_coins, generated);
                Some(build_reserve_snapshot(
                    height,
                    supply,
                    already_generated_coins,
                    height,
                ))
            }
            _ => None,
        };
        Ok(record)
    }
}

/// Whether a transaction's outputs carry an asset tag other than its input
/// tag, the `source != dest` test of `get_tx_asset_types`.
fn moves_between_assets(tx: &Transaction) -> bool {
    let sources: BTreeSet<&[u8]> = tx
        .prefix
        .vin
        .iter()
        .filter_map(|input| match input {
            zephyr_primitives::TxIn::Key { asset_type, .. } => Some(asset_type.as_slice()),
            _ => None,
        })
        .collect();
    tx.prefix
        .vout
        .iter()
        .filter_map(|output| output.target.asset_type())
        .any(|tag| !sources.contains(tag))
}

/// Number of block ids requested per object round, matching
/// `BLOCKS_SYNCHRONIZING_DEFAULT_COUNT`.
pub const BLOCKS_PER_CHUNK: usize = 20;

/// The structural checks `t_cryptonote_protocol_handler::
/// handle_response_chain_entry` applies before it trusts a chain entry:
/// a non-empty id list, consistent start and total heights, a matching
/// weight array, the `BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT` cap, the
/// `CRYPTONOTE_MAX_BLOCK_NUMBER` ceiling, and no duplicate ids.
pub fn validate_chain_response(chain: &ChainResponse) -> Result<(), P2pError> {
    let ids = &chain.m_block_ids.0;
    if ids.is_empty() {
        return Err(P2pError::InvalidChain(
            "peer returned an empty block id list".to_owned(),
        ));
    }
    let count = ids.len() as u64;
    if chain.total_height < count || chain.start_height > chain.total_height - count {
        return Err(P2pError::InvalidChain(
            "invalid start height, block count, or total height".to_owned(),
        ));
    }
    if !chain.m_block_weights.0.is_empty() && chain.m_block_weights.0.len() != ids.len() {
        return Err(P2pError::InvalidChain(
            "block weight array does not match the block id list".to_owned(),
        ));
    }
    if chain.total_height >= CRYPTONOTE_MAX_BLOCK_NUMBER
        || ids.len() > BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT
    {
        return Err(P2pError::InvalidChain(format!(
            "chain entry with total height {} and {} block ids exceeds the limits",
            chain.total_height,
            ids.len()
        )));
    }
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    if !ids.iter().all(|id| seen.insert(*id)) {
        return Err(P2pError::InvalidChain(
            "duplicate blocks in chain entry response".to_owned(),
        ));
    }
    Ok(())
}

/// `core_rpc_server::get_block_reward`: the sum of every coinbase output
/// amount in `uint64_t`, which wraps on overflow in the C++ reference. Zephyr
/// coinbases mix ZPH and, from HF6, ZSD yield outputs; the RPC `reward` field
/// is this mixed sum and `block_header_response::rewards` is never filled.
#[must_use]
pub fn coinbase_reward(block: &Block) -> u64 {
    wrapping_amount_sum(
        block
            .miner_tx
            .prefix
            .vout
            .iter()
            .map(|output| output.amount),
    )
}

/// `uint64_t` accumulation with C++ wrap around semantics.
fn wrapping_amount_sum(amounts: impl IntoIterator<Item = u64>) -> u64 {
    amounts
        .into_iter()
        .fold(0_u64, |total, amount| total.wrapping_add(amount))
}

fn connect_with_timeout(address: &str, timeout: Duration) -> Result<TcpStream, P2pError> {
    let mut last_error = None;
    for resolved in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&resolved, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(P2pError::Io(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no socket address resolved",
        )
    })))
}

/// Generate a non-zero peer id for the handshake.
///
/// `zephyrd` assigns a random `peerid_type`; a mixed timestamp and process id
/// is sufficient to avoid self collisions across restart.
fn random_peer_id() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64);
    let mixed = nanos ^ (u64::from(std::process::id()) << 32) ^ 0x9e37_79b9_7f4a_7c15;
    if mixed == 0 {
        1
    } else {
        mixed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zephyr_primitives::{TxOut, TxOutTarget};

    #[test]
    fn command_round_trip() {
        for id in [
            COMMAND_HANDSHAKE_ID,
            COMMAND_TIMED_SYNC_ID,
            COMMAND_PING_ID,
            NOTIFY_REQUEST_CHAIN_ID,
            NOTIFY_RESPONSE_CHAIN_ENTRY_ID,
            NOTIFY_REQUEST_GET_OBJECTS_ID,
            NOTIFY_RESPONSE_GET_OBJECTS_ID,
        ] {
            assert_eq!(u32::from(ZephyrCommand::from(id)), id);
        }
        assert_eq!(u32::from(ZephyrCommand::Unknown(42)), 42);
    }

    fn chain(start: u64, total: u64, ids: Vec<Hash32>, weights: Vec<u64>) -> ChainResponse {
        ChainResponse {
            start_height: start,
            total_height: total,
            cumulative_difficulty: 0,
            cumulative_difficulty_top64: 0,
            m_block_ids: HashList(ids),
            m_block_weights: U64List(weights),
            first_block: Bytes::new(),
        }
    }

    fn ids(count: usize) -> Vec<Hash32> {
        (0..count)
            .map(|i| {
                let mut id = [0_u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_le_bytes());
                id
            })
            .collect()
    }

    /// 05c item 4: the per command limits are C++ `get_max_bytes`, capped by
    /// the 100 MB packet ceiling, and unknown commands no longer get
    /// `u64::MAX`.
    #[test]
    fn bucket_limits_follow_connection_context_get_max_bytes() {
        assert_eq!(ZephyrCommand::Handshake.bucket_size_limit(), 65_536);
        assert_eq!(ZephyrCommand::TimedSync.bucket_size_limit(), 65_536);
        assert_eq!(ZephyrCommand::Ping.bucket_size_limit(), 4_096);
        assert_eq!(
            ZephyrCommand::RequestSupportFlags.bucket_size_limit(),
            4_096
        );
        assert_eq!(
            ZephyrCommand::RequestGetObjects.bucket_size_limit(),
            2 * 1024 * 1024
        );
        assert_eq!(ZephyrCommand::RequestChain.bucket_size_limit(), 512 * 1024);
        assert_eq!(
            ZephyrCommand::ResponseChainEntry.bucket_size_limit(),
            4 * 1024 * 1024
        );
        assert_eq!(
            ZephyrCommand::ResponseGetObjects.bucket_size_limit(),
            MAX_PACKET_SIZE
        );
        assert_eq!(ZephyrCommand::NewBlock.bucket_size_limit(), MAX_PACKET_SIZE);
        assert_eq!(
            ZephyrCommand::Unknown(9_999).bucket_size_limit(),
            MAX_PACKET_SIZE
        );
        let protocol = zephyr_protocol();
        assert_eq!(protocol.max_packet_size_before_handshake, 256 * 1024);
        assert_eq!(protocol.max_packet_size, MAX_PACKET_SIZE);
        // `LevinFraming` decodes with the Cuprate default protocol; it must
        // stay identical to the explicit Zephyr parameters.
        assert_eq!(Protocol::default(), protocol);
    }

    fn header(command: u32, size: u64, flags: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_SIZE);
        bytes.extend_from_slice(&LEVIN_SIGNATURE.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.push(u8::from(flags == LEVIN_REQUEST_FLAGS));
        bytes.extend_from_slice(&command.to_le_bytes());
        bytes.extend_from_slice(&0_i32.to_le_bytes());
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&LEVIN_PROTOCOL_VERSION.to_le_bytes());
        bytes
    }

    /// 05c item 4: a hostile peer cannot announce a large bucket before the
    /// handshake, nor a ping larger than 4 KiB afterwards. Both are rejected
    /// from the 33 byte header alone, before any body allocation.
    #[test]
    fn oversized_buckets_are_rejected_from_the_header() {
        let mut framing = LevinFraming::default();
        let pre = header(COMMAND_HANDSHAKE_ID, 300 * 1024, LEVIN_RESPONSE_FLAGS);
        assert!(matches!(
            framing.push(&pre),
            Err(P2pError::Levin(BucketError::BucketExceededMaxSize))
        ));

        // A command whose own limit is 128 MB is still held to 256 KiB until
        // a handshake bucket has been seen.
        let mut framing = LevinFraming::default();
        let early = header(NOTIFY_NEW_BLOCK_ID, MAX_PACKET_SIZE_BEFORE_HANDSHAKE + 1, 0);
        assert!(matches!(
            framing.push(&early),
            Err(P2pError::Levin(BucketError::BucketExceededMaxSize))
        ));

        let mut framing = LevinFraming::default();
        let ping = header(COMMAND_PING_ID, 4_097, LEVIN_REQUEST_FLAGS);
        assert!(matches!(
            framing.push(&ping),
            Err(P2pError::Levin(BucketError::BucketExceededMaxSize))
        ));

        let mut framing = LevinFraming::default();
        let chain = header(NOTIFY_RESPONSE_CHAIN_ENTRY_ID, 5 * 1024 * 1024, 0);
        assert!(matches!(
            framing.push(&chain),
            Err(P2pError::Levin(BucketError::BucketExceededMaxSize))
        ));
    }

    /// 05c item 4: `m_block_ids` is capped and cross checked exactly like
    /// `handle_response_chain_entry`.
    #[test]
    fn chain_entry_validation_matches_handle_response_chain_entry() {
        assert!(validate_chain_response(&chain(5, 10, ids(3), Vec::new())).is_ok());
        assert!(validate_chain_response(&chain(5, 10, ids(3), vec![1, 2, 3])).is_ok());
        // Empty list.
        assert!(validate_chain_response(&chain(0, 10, Vec::new(), Vec::new())).is_err());
        // Total height below the id count, and start beyond total - count.
        assert!(validate_chain_response(&chain(0, 2, ids(3), Vec::new())).is_err());
        assert!(validate_chain_response(&chain(8, 10, ids(3), Vec::new())).is_err());
        // Weight array of the wrong size.
        assert!(validate_chain_response(&chain(5, 10, ids(3), vec![1])).is_err());
        // Over the id cap and over the block number ceiling.
        let big = BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT + 1;
        assert!(validate_chain_response(&chain(0, big as u64, ids(big), Vec::new())).is_err());
        assert!(validate_chain_response(&chain(
            0,
            CRYPTONOTE_MAX_BLOCK_NUMBER,
            ids(1),
            Vec::new()
        ))
        .is_err());
        // Duplicate ids.
        let mut duplicated = ids(3);
        duplicated[2] = duplicated[0];
        assert!(validate_chain_response(&chain(0, 10, duplicated, Vec::new())).is_err());
    }

    /// 05c item 8: `reward` is the C++ `get_block_reward` sum, which wraps.
    /// `ZEPH-RS-03`: the referenced pricing record is loaded for every
    /// transaction whose outputs leave the input asset, whatever its burnt
    /// and minted amounts say.
    #[test]
    fn zeph_rs_03_two_asset_transactions_are_detected_by_tags() {
        let output = |asset: &[u8]| TxOut {
            amount: 0,
            target: TxOutTarget::TaggedKey {
                key: [9; 32],
                asset_type: asset.to_vec(),
                view_tag: 0,
            },
        };
        let mut tx = Transaction {
            prefix: zephyr_primitives::TransactionPrefix {
                version: 2,
                unlock_time: 0,
                vin: vec![zephyr_primitives::TxIn::Key {
                    amount: 0,
                    asset_type: b"ZPH".to_vec(),
                    key_offsets: vec![1],
                    k_image: [1; 32],
                }],
                vout: vec![output(b"ZPH"), output(b"ZPH")],
                extra: Vec::new(),
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: vec![6],
            rct_prunable: Vec::new(),
        };
        assert!(!moves_between_assets(&tx));
        tx.prefix.vout[1] = output(b"ZSD");
        // `amount_burnt == 0` makes `is_conversion()` false, but the tags
        // still move between assets.
        assert!(!tx.is_conversion());
        assert!(moves_between_assets(&tx));
    }

    #[test]
    fn coinbase_reward_wraps_like_get_block_reward() {
        assert_eq!(wrapping_amount_sum([u64::MAX, 5]), 4);
        assert_eq!(wrapping_amount_sum([7, 5]), 12);
        assert_eq!(wrapping_amount_sum([]), 0);
    }

    #[test]
    fn hash_list_packs_into_one_blob() {
        let hashes = vec![[1_u8; 32], [2_u8; 32], [3_u8; 32]];
        let mut bytes = BytesMut::new();
        cuprate_epee_encoding::write_bytes(
            hashes.iter().flatten().copied().collect::<Vec<u8>>(),
            &mut bytes,
        )
        .unwrap();
        let mut reader = bytes.freeze();
        let decoded = HashList::read(
            &mut reader,
            &Marker {
                inner_marker: cuprate_epee_encoding::InnerMarker::String,
                is_seq: false,
            },
            EpeeValueLimits::default(),
        )
        .unwrap();
        assert_eq!(decoded.0, hashes);
    }
}
