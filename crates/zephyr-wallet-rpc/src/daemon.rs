//! Blocking HTTP client for the C++ `zephyrd` wallet synchronization RPCs.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut};
use cuprate_epee_encoding::{
    epee_object, from_bytes, to_bytes, EpeeObject, EpeeValue, EpeeValueLimits, Marker,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use zephyr_oracle::PricingRecord;

const MAX_HEADER_SIZE: usize = 64 * 1024;
const MAX_BODY_SIZE: usize = 64 * 1024 * 1024;

/// Daemon transport or protocol failure.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Invalid daemon URL.
    #[error("invalid daemon URL: {0}")]
    Url(String),
    /// Socket or HTTP failure.
    #[error("daemon I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Total request deadline elapsed.
    #[error("daemon request timed out")]
    Timeout,
    /// Daemon returned a non-success HTTP status.
    #[error("daemon returned HTTP {0}")]
    HttpStatus(u16),
    /// HTTP response was malformed or too large.
    #[error("invalid daemon HTTP response: {0}")]
    Http(String),
    /// Epee binary decoding failed.
    #[error("daemon Epee error: {0}")]
    Epee(String),
    /// JSON decoding failed.
    #[error("daemon JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Daemon application status was not OK.
    #[error("daemon returned {status}: {reason}")]
    Status {
        /// Daemon status string.
        status: String,
        /// Optional reason.
        reason: String,
    },
}

/// Concatenated 32 byte hashes encoded as one Epee byte string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashList(pub Vec<[u8; 32]>);

impl EpeeValue for HashList {
    const MARKER: Marker = Marker {
        inner_marker: cuprate_epee_encoding::InnerMarker::String,
        is_seq: false,
    };

    fn read<B: Buf>(
        reader: &mut B,
        marker: &Marker,
        _: EpeeValueLimits,
    ) -> cuprate_epee_encoding::Result<Self> {
        let bytes = Vec::<u8>::read(reader, marker, EpeeValueLimits::default())?;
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

    fn write<B: BufMut>(self, writer: &mut B) -> cuprate_epee_encoding::Result<()> {
        let bytes: Vec<u8> = self.0.into_iter().flatten().collect();
        bytes.write(writer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GetBlocksRequest {
    client: String,
    requested_info: u8,
    block_ids: HashList,
    start_height: u64,
    prune: bool,
    no_miner_tx: bool,
    pool_info_since: u64,
}
epee_object!(
    GetBlocksRequest,
    client: String,
    requested_info: u8 = 0_u8,
    block_ids: HashList,
    start_height: u64,
    prune: bool,
    no_miner_tx: bool = false,
    pool_info_since: u64 = 0_u64,
);

/// A complete block and its transaction blobs returned by `/get_blocks.bin`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockCompleteEntry {
    /// Whether this is a pruned entry. Pruned entries are rejected by this client.
    pub pruned: bool,
    /// Serialized block.
    pub block: Vec<u8>,
    /// Daemon supplied block weight.
    pub block_weight: u64,
    /// Serialized non-miner transactions.
    pub txs: Vec<Vec<u8>>,
}
epee_object!(
    BlockCompleteEntry,
    pruned: bool = false,
    block: Vec<u8>,
    block_weight: u64 = 0_u64,
    txs: Vec<Vec<u8>> = Vec::<Vec<u8>>::new(),
);

/// Global output indices for one transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxOutputIndices {
    /// Global indices in transaction output order.
    pub indices: Vec<u64>,
}
epee_object!(TxOutputIndices, indices: Vec<u64> = Vec::<u64>::new(),);

/// Global output indices for one block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockOutputIndices {
    /// Per-transaction indices.
    pub indices: Vec<TxOutputIndices>,
}
epee_object!(BlockOutputIndices, indices: Vec<TxOutputIndices> = Vec::<TxOutputIndices>::new(),);

/// Asset-specific output indices for one block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockAssetTypeOutputIndices {
    /// Per-transaction indices.
    pub indices: Vec<TxOutputIndices>,
}
epee_object!(
    BlockAssetTypeOutputIndices,
    indices: Vec<TxOutputIndices> = Vec::<TxOutputIndices>::new(),
);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetBlocksResponse {
    status: String,
    untrusted: bool,
    credits: u64,
    top_hash: String,
    blocks: Vec<BlockCompleteEntry>,
    start_height: u64,
    current_height: u64,
    output_indices: Vec<BlockOutputIndices>,
    asset_type_output_indices: Vec<BlockAssetTypeOutputIndices>,
    daemon_time: u64,
}
epee_object!(
    GetBlocksResponse,
    status: String,
    untrusted: bool = false,
    credits: u64 = 0_u64,
    top_hash: String = String::new(),
    // epee omits empty containers, so every list defaults to empty.
    blocks: Vec<BlockCompleteEntry> = Vec::<BlockCompleteEntry>::new(),
    start_height: u64 = 0_u64,
    current_height: u64 = 0_u64,
    output_indices: Vec<BlockOutputIndices> = Vec::<BlockOutputIndices>::new(),
    asset_type_output_indices: Vec<BlockAssetTypeOutputIndices> = Vec::<BlockAssetTypeOutputIndices>::new(),
    daemon_time: u64 = 0_u64,
);

/// Blocks and indices returned by `get_blocks`.
#[derive(Debug, Clone)]
pub struct BlocksResponse {
    /// Blocks in chain order.
    pub blocks: Vec<BlockCompleteEntry>,
    /// First returned height.
    pub start_height: u64,
    /// Daemon chain height.
    pub current_height: u64,
    /// Global output indices.
    pub output_indices: Vec<BlockOutputIndices>,
    /// Asset-specific output indices.
    pub asset_type_output_indices: Vec<BlockAssetTypeOutputIndices>,
    /// Daemon adjusted time.
    pub daemon_time: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GetHashesRequest {
    client: String,
    block_ids: HashList,
    start_height: u64,
}
epee_object!(GetHashesRequest, client: String, block_ids: HashList, start_height: u64,);
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetHashesResponse {
    status: String,
    m_block_ids: HashList,
    start_height: u64,
    current_height: u64,
}
epee_object!(
    GetHashesResponse,
    status: String,
    m_block_ids: HashList = HashList::default(),
    start_height: u64 = 0_u64,
    current_height: u64 = 0_u64,
);

/// Hash chain returned by `get_hashes`.
#[derive(Debug, Clone)]
pub struct HashesResponse {
    /// Packed chain hashes.
    pub block_ids: Vec<[u8; 32]>,
    /// First height.
    pub start_height: u64,
    /// Daemon chain height.
    pub current_height: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GetOutputIndexesRequest {
    client: String,
    txid: [u8; 32],
}
epee_object!(GetOutputIndexesRequest, client: String, txid: [u8; 32],);
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetOutputIndexesResponse {
    status: String,
    o_indexes: Vec<u64>,
    asset_type_output_indices: Vec<u64>,
}
epee_object!(
    GetOutputIndexesResponse,
    status: String,
    o_indexes: Vec<u64> = Vec::<u64>::new(),
    asset_type_output_indices: Vec<u64> = Vec::<u64>::new(),
);

/// Output index query for `/get_outs.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputQuery {
    /// Amount, zero for RingCT.
    pub amount: u64,
    /// Asset-specific or global output index.
    pub index: u64,
    /// Whether `index` is global rather than asset-specific.
    pub is_global_out: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct GetOutputsRequest {
    client: String,
    outputs: Vec<OutputQuery>,
    get_txid: bool,
    asset_type: String,
}
epee_object!(
    GetOutputsRequest,
    client: String,
    outputs: Vec<OutputQuery>,
    get_txid: bool = true,
    asset_type: String,
);
epee_object!(OutputQuery, amount: u64, index: u64, is_global_out: bool = false,);

/// One ring member returned by the daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutputKey {
    /// One-time public key.
    pub key: [u8; 32],
    /// Pedersen commitment.
    pub mask: [u8; 32],
    /// Whether the daemon considers this output unlocked.
    pub unlocked: bool,
    /// Containing block height.
    pub height: u64,
    /// Containing transaction id.
    pub txid: [u8; 32],
    /// Global output id.
    pub output_id: u64,
}
epee_object!(
    OutputKey,
    key: [u8; 32],
    mask: [u8; 32],
    unlocked: bool,
    height: u64,
    txid: [u8; 32],
    output_id: u64,
);
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetOutputsResponse {
    status: String,
    outs: Vec<OutputKey>,
}
epee_object!(
    GetOutputsResponse,
    status: String,
    outs: Vec<OutputKey> = Vec::<OutputKey>::new(),
);

/// Output distribution for one amount.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OutputDistribution {
    /// Amount, zero for RingCT.
    #[serde(default)]
    pub amount: u64,
    /// First distribution height.
    #[serde(default)]
    pub start_height: u64,
    /// Per-height or cumulative output counts.
    #[serde(default)]
    pub distribution: Vec<u64>,
    /// Outputs before `start_height`, subtracted by the daemon from the
    /// first non-cumulative entry.
    #[serde(default)]
    pub base: u64,
    /// Number of global outputs available for selection.
    #[serde(default)]
    pub num_spendable_global_outs: u64,
}

impl OutputDistribution {
    /// `get_rct_distribution`: prefix sum of the non-cumulative counts.
    #[must_use]
    pub fn cumulative(&self) -> Vec<u64> {
        let mut total = 0_u64;
        self.distribution
            .iter()
            .map(|count| {
                total = total.saturating_add(*count);
                total
            })
            .collect()
    }
}

/// `get_fee_estimate` result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeeEstimate {
    /// Legacy single fee per byte.
    pub fee: u64,
    /// Fee quantization mask.
    pub quantization_mask: u64,
    /// 2021 scaling fees for priorities 1 through 4.
    pub fees: Vec<u64>,
}

impl FeeEstimate {
    /// `wallet2::get_base_fee(priority)`: clamp to 1..=4 and index `fees`,
    /// falling back to `FEE_PER_BYTE`.
    #[must_use]
    pub fn base_fee(&self, priority: u32) -> u64 {
        let index = priority.clamp(1, 4) as usize - 1;
        self.fees.get(index).copied().unwrap_or(300_000)
    }
}

/// Subset of `/get_info` the wallet needs.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DaemonInfo {
    /// Chain height.
    #[serde(default)]
    pub height: u64,
    /// Daemon adjusted network time.
    #[serde(default)]
    pub adjusted_time: u64,
    /// Target height while syncing.
    #[serde(default)]
    pub target_height: u64,
    /// Network flags.
    #[serde(default)]
    pub mainnet: bool,
    /// Testnet flag.
    #[serde(default)]
    pub testnet: bool,
    /// Stagenet flag.
    #[serde(default)]
    pub stagenet: bool,
}

/// One transaction returned by `/gettransactions`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DaemonTransaction {
    /// Transaction id.
    #[serde(default)]
    pub tx_hash: String,
    /// Full transaction blob as hex.
    #[serde(default)]
    pub as_hex: String,
    /// True when the transaction is still in the pool.
    #[serde(default)]
    pub in_pool: bool,
    /// Containing block height.
    #[serde(default)]
    pub block_height: u64,
}

/// Result of submitting a transaction.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SendRawTransactionResponse {
    /// Daemon status.
    pub status: String,
    /// Rejection reason.
    #[serde(default)]
    pub reason: String,
    /// True when validation succeeded without relay.
    #[serde(default)]
    pub not_relayed: bool,
    /// Double-spend rejection flag.
    #[serde(default)]
    pub double_spend: bool,
    /// Invalid input rejection flag.
    #[serde(default)]
    pub invalid_input: bool,
    /// Invalid output rejection flag.
    #[serde(default)]
    pub invalid_output: bool,
    /// Insufficient fee rejection flag.
    #[serde(default)]
    pub fee_too_low: bool,
    /// Sanity-check rejection flag.
    #[serde(default)]
    pub sanity_check_failed: bool,
}

#[derive(Debug, Clone)]
struct DaemonUrl {
    host: String,
    port: u16,
    base_path: String,
}

/// True for text safe to place in an HTTP request line or `Host` header: no
/// whitespace or control characters (so no CRLF header injection), and none
/// of the URL delimiters that would change what the text means.
fn is_plain_url_text(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#' | b'@' | b'\\'))
}

impl DaemonUrl {
    fn parse(value: &str) -> Result<Self, DaemonError> {
        let rest = value
            .strip_prefix("http://")
            .ok_or_else(|| DaemonError::Url("only http:// URLs are supported".to_owned()))?;
        if !is_plain_url_text(rest) {
            return Err(DaemonError::Url(
                "daemon URL contains whitespace, control characters, credentials, a query, or a fragment"
                    .to_owned(),
            ));
        }
        let (authority, base_path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .ok_or_else(|| DaemonError::Url("unclosed IPv6 address".to_owned()))?;
            let port = suffix
                .strip_prefix(':')
                .map_or(Ok(80), str::parse)
                .map_err(|_| DaemonError::Url("invalid port".to_owned()))?;
            (host.to_owned(), port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            let port = port
                .parse()
                .map_err(|_| DaemonError::Url("invalid port".to_owned()))?;
            (host.to_owned(), port)
        } else {
            (authority.to_owned(), 80)
        };
        if host.is_empty() {
            return Err(DaemonError::Url("missing host".to_owned()));
        }
        Ok(Self {
            host,
            port,
            base_path: base_path.to_owned(),
        })
    }

    fn path(&self, endpoint: &str) -> String {
        if self.base_path.is_empty() {
            endpoint.to_owned()
        } else {
            format!("/{}{}", self.base_path, endpoint)
        }
    }
}

/// C++ daemon client with strict body limits and total request deadlines.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    url: DaemonUrl,
    timeout: Duration,
    client: String,
    host_header: Option<String>,
}

impl DaemonClient {
    /// Create a client for an `http://host:port` daemon URL.
    pub fn new(url: &str, timeout: Duration) -> Result<Self, DaemonError> {
        Ok(Self {
            url: DaemonUrl::parse(url)?,
            timeout,
            client: String::new(),
            host_header: None,
        })
    }

    /// Send `Host: <host>` instead of the connect address, for daemons behind
    /// a name-routed reverse proxy or a local TLS tunnel.
    #[must_use]
    pub fn with_host_header(mut self, host: impl Into<String>) -> Self {
        self.host_header = Some(host.into());
        self
    }

    /// Set the optional daemon client identification string.
    pub fn with_client_id(mut self, client: impl Into<String>) -> Self {
        self.client = client.into();
        self
    }

    /// Fetch blocks with global and asset-specific output indices.
    pub fn get_blocks(
        &self,
        block_ids: Vec<[u8; 32]>,
        start_height: u64,
    ) -> Result<BlocksResponse, DaemonError> {
        let request = GetBlocksRequest {
            client: self.client.clone(),
            requested_info: 0,
            block_ids: HashList(block_ids),
            start_height,
            prune: false,
            no_miner_tx: false,
            pool_info_since: 0,
        };
        let response: GetBlocksResponse = self.epee("/get_blocks.bin", &request)?;
        check_status(&response.status, "")?;
        if response.blocks.iter().any(|block| block.pruned) {
            return Err(DaemonError::Http(
                "pruned block returned to unpruned request".to_owned(),
            ));
        }
        Ok(BlocksResponse {
            blocks: response.blocks,
            start_height: response.start_height,
            current_height: response.current_height,
            output_indices: response.output_indices,
            asset_type_output_indices: response.asset_type_output_indices,
            daemon_time: response.daemon_time,
        })
    }

    /// Fetch a chain of block hashes.
    pub fn get_hashes(
        &self,
        block_ids: Vec<[u8; 32]>,
        start_height: u64,
    ) -> Result<HashesResponse, DaemonError> {
        let response: GetHashesResponse = self.epee(
            "/get_hashes.bin",
            &GetHashesRequest {
                client: self.client.clone(),
                block_ids: HashList(block_ids),
                start_height,
            },
        )?;
        check_status(&response.status, "")?;
        Ok(HashesResponse {
            block_ids: response.m_block_ids.0,
            start_height: response.start_height,
            current_height: response.current_height,
        })
    }

    /// Fetch global and asset-specific output indices for one transaction.
    pub fn get_output_indexes(&self, txid: [u8; 32]) -> Result<(Vec<u64>, Vec<u64>), DaemonError> {
        let response: GetOutputIndexesResponse = self.epee(
            "/get_o_indexes.bin",
            &GetOutputIndexesRequest {
                client: self.client.clone(),
                txid,
            },
        )?;
        check_status(&response.status, "")?;
        Ok((response.o_indexes, response.asset_type_output_indices))
    }

    /// Fetch ordered ring members for an asset, chunking requests at 1000 entries.
    pub fn get_outs(
        &self,
        asset: &str,
        outputs: &[OutputQuery],
    ) -> Result<Vec<OutputKey>, DaemonError> {
        let mut result = Vec::with_capacity(outputs.len());
        for chunk in outputs.chunks(1000) {
            let response: GetOutputsResponse = self.epee(
                "/get_outs.bin",
                &GetOutputsRequest {
                    client: self.client.clone(),
                    outputs: chunk.to_vec(),
                    get_txid: false,
                    asset_type: asset.to_owned(),
                },
            )?;
            check_status(&response.status, "")?;
            if response.outs.len() != chunk.len() {
                return Err(DaemonError::Http(format!(
                    "get_outs returned {} entries for {} requests",
                    response.outs.len(),
                    chunk.len()
                )));
            }
            result.extend(response.outs);
        }
        Ok(result)
    }

    /// Fetch a per-asset output distribution as JSON integers.
    pub fn get_output_distribution(
        &self,
        asset: &str,
        from_height: u64,
        to_height: u64,
    ) -> Result<OutputDistribution, DaemonError> {
        #[derive(Serialize)]
        struct Params<'a> {
            client: &'a str,
            amounts: [u64; 1],
            from_height: u64,
            to_height: u64,
            rct_asset_type: &'a str,
            cumulative: bool,
            binary: bool,
            compress: bool,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            distributions: Vec<OutputDistribution>,
        }
        let result: Reply = self.json_rpc(
            "get_output_distribution",
            &Params {
                client: &self.client,
                amounts: [0],
                from_height,
                to_height,
                rct_asset_type: asset,
                cumulative: false,
                binary: false,
                compress: false,
            },
        )?;
        check_status(&result.status, "")?;
        result
            .distributions
            .into_iter()
            .next()
            .ok_or_else(|| DaemonError::Http("missing amount-zero distribution".to_owned()))
    }

    /// Fetch the per-byte fees for every priority and the quantization mask.
    pub fn get_fee_estimate(&self, grace_blocks: u64) -> Result<FeeEstimate, DaemonError> {
        #[derive(Serialize)]
        struct Params<'a> {
            client: &'a str,
            grace_blocks: u64,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            fee: u64,
            #[serde(default)]
            quantization_mask: u64,
            #[serde(default)]
            fees: Vec<u64>,
        }
        let reply: Reply = self.json_rpc(
            "get_fee_estimate",
            &Params {
                client: &self.client,
                grace_blocks,
            },
        )?;
        check_status(&reply.status, "")?;
        Ok(FeeEstimate {
            fee: reply.fee,
            quantization_mask: reply.quantization_mask.max(1),
            fees: reply.fees,
        })
    }

    /// `/get_info`: height and adjusted time.
    pub fn get_info(&self) -> Result<DaemonInfo, DaemonError> {
        #[derive(Serialize)]
        struct Empty {}
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(flatten)]
            info: DaemonInfo,
        }
        let reply: Reply = self.post_json("/get_info", &Empty {})?;
        check_status(&reply.status, "")?;
        Ok(reply.info)
    }

    /// `hard_fork_info`: the current hard fork version.
    pub fn hard_fork_version(&self) -> Result<u8, DaemonError> {
        #[derive(Serialize)]
        struct Empty {}
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            version: u8,
        }
        let reply: Reply = self.json_rpc("hard_fork_info", &Empty {})?;
        check_status(&reply.status, "")?;
        Ok(reply.version)
    }

    /// `getblockheaderbyheight`: the pricing record and hard fork at `height`.
    pub fn get_pricing_record(&self, height: u64) -> Result<(PricingRecord, u8), DaemonError> {
        #[derive(Serialize)]
        struct Params {
            height: u64,
        }
        #[derive(Deserialize)]
        struct Header {
            major_version: u8,
            #[serde(default)]
            pricing_record: Option<PricingRecord>,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            block_header: Header,
        }
        let reply: Reply = self.json_rpc("getblockheaderbyheight", &Params { height })?;
        check_status(&reply.status, "")?;
        let record = reply
            .block_header
            .pricing_record
            .ok_or_else(|| DaemonError::Http("block header has no pricing record".to_owned()))?;
        Ok((record, reply.block_header.major_version))
    }

    /// Block id at `height`, from `getblockheaderbyheight`.
    pub fn get_block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        #[derive(Serialize)]
        struct Params {
            height: u64,
        }
        #[derive(Deserialize)]
        struct Header {
            hash: String,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            block_header: Header,
        }
        let reply: Reply = self.json_rpc("getblockheaderbyheight", &Params { height })?;
        check_status(&reply.status, "")?;
        let bytes = zephyr_crypto::from_hex(&reply.block_header.hash)
            .map_err(|_| DaemonError::Http("invalid block hash".to_owned()))?;
        bytes
            .try_into()
            .map_err(|_| DaemonError::Http("invalid block hash length".to_owned()))
    }

    /// `get_circulating_supply`: `(currency_label, amount)` pairs.
    pub fn get_circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        #[derive(Serialize)]
        struct Empty {}
        #[derive(Deserialize)]
        struct Entry {
            currency_label: String,
            amount: String,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            supply_tally: Vec<Entry>,
        }
        let reply: Reply = self.json_rpc("get_circulating_supply", &Empty {})?;
        check_status(&reply.status, "")?;
        reply
            .supply_tally
            .into_iter()
            .map(|entry| {
                // Amounts are decimal strings of up to 128 bits; the Djed
                // supply math works in u64 atomic units.
                let amount = entry
                    .amount
                    .parse::<u128>()
                    .map_err(|_| DaemonError::Http("invalid supply amount".to_owned()))?;
                Ok((
                    entry.currency_label,
                    u64::try_from(amount).unwrap_or(u64::MAX),
                ))
            })
            .collect()
    }

    /// `get_pricing_record_history`.
    pub fn get_pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError> {
        #[derive(Serialize)]
        struct Empty {}
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            pricing_record_history: Vec<PricingRecord>,
        }
        let reply: Reply = self.json_rpc("get_pricing_record_history", &Empty {})?;
        check_status(&reply.status, "")?;
        Ok(reply.pricing_record_history)
    }

    /// `/gettransactions` without JSON decoding.
    pub fn get_transactions(
        &self,
        txids: &[String],
    ) -> Result<Vec<DaemonTransaction>, DaemonError> {
        #[derive(Serialize)]
        struct Request<'a> {
            txs_hashes: &'a [String],
            decode_as_json: bool,
            prune: bool,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            txs: Vec<DaemonTransaction>,
        }
        let reply: Reply = self.post_json(
            "/gettransactions",
            &Request {
                txs_hashes: txids,
                decode_as_json: false,
                prune: false,
            },
        )?;
        check_status(&reply.status, "")?;
        Ok(reply.txs)
    }

    /// Validate or relay a serialized transaction through `/send_raw_transaction`.
    pub fn send_raw_transaction(
        &self,
        tx_as_hex: &str,
        do_not_relay: bool,
    ) -> Result<SendRawTransactionResponse, DaemonError> {
        #[derive(Serialize)]
        struct Request<'a> {
            client: &'a str,
            tx_as_hex: &'a str,
            do_not_relay: bool,
            do_sanity_checks: bool,
        }
        let response: SendRawTransactionResponse = self.post_json(
            "/send_raw_transaction",
            &Request {
                client: &self.client,
                tx_as_hex,
                do_not_relay,
                do_sanity_checks: true,
            },
        )?;
        check_status(&response.status, &response.reason)?;
        Ok(response)
    }

    fn epee<Req, Resp>(&self, path: &str, request: &Req) -> Result<Resp, DaemonError>
    where
        Req: EpeeObject + Clone,
        Resp: EpeeObject,
    {
        let body = to_bytes(request.clone())
            .map_err(|error| DaemonError::Epee(error.to_string()))?
            .to_vec();
        let response = self.post(path, &body, "application/octet-stream")?;
        from_bytes(&mut response.as_slice()).map_err(|error| DaemonError::Epee(error.to_string()))
    }

    fn json_rpc<Params: Serialize, Reply: DeserializeOwned>(
        &self,
        method: &str,
        params: &Params,
    ) -> Result<Reply, DaemonError> {
        #[derive(Serialize)]
        struct Request<'a, P> {
            jsonrpc: &'a str,
            id: u32,
            method: &'a str,
            params: &'a P,
        }
        #[derive(Deserialize)]
        struct Response<R> {
            result: R,
        }
        let response: Response<Reply> = self.post_json(
            "/json_rpc",
            &Request {
                jsonrpc: "2.0",
                id: 0,
                method,
                params,
            },
        )?;
        Ok(response.result)
    }

    fn post_json<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        request: &T,
    ) -> Result<R, DaemonError> {
        let body = serde_json::to_vec(request)?;
        let response = self.post(path, &body, "application/json; charset=utf-8")?;
        Ok(serde_json::from_slice(&response)?)
    }

    fn post(&self, path: &str, body: &[u8], content_type: &str) -> Result<Vec<u8>, DaemonError> {
        if body.len() > MAX_BODY_SIZE {
            return Err(DaemonError::Http("request body too large".to_owned()));
        }
        let path = self.url.path(path);
        let host = match &self.host_header {
            Some(host) if !is_plain_url_text(host) || host.is_empty() => {
                return Err(DaemonError::Url("invalid Host header override".to_owned()));
            }
            Some(host) => host.clone(),
            None if self.url.host.contains(':') => format!("[{}]:{}", self.url.host, self.url.port),
            None => format!("{}:{}", self.url.host, self.url.port),
        };
        let started = Instant::now();
        let address = (self.url.host.as_str(), self.url.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| DaemonError::Url("host did not resolve".to_owned()))?;
        let mut stream = TcpStream::connect_timeout(&address, self.remaining(started)?)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: zephyr-rs/0.1\r\nAccept: application/octet-stream, application/json\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;

        let mut response = Vec::new();
        let mut header_end = None;
        let mut buffer = [0_u8; 8192];
        while header_end.is_none() {
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                return Err(DaemonError::Http("truncated response headers".to_owned()));
            }
            response.extend_from_slice(&buffer[..count]);
            if response.len() > MAX_HEADER_SIZE {
                return Err(DaemonError::Http("response headers too large".to_owned()));
            }
            header_end = find_bytes(&response, b"\r\n\r\n").map(|index| index + 4);
            let _ = self.remaining(started)?;
        }
        let Some(header_end) = header_end else {
            return Err(DaemonError::Http("truncated response headers".to_owned()));
        };
        let mut body_bytes = response.split_off(header_end);
        let headers = std::str::from_utf8(&response)
            .map_err(|_| DaemonError::Http("non-UTF-8 response headers".to_owned()))?;
        let mut lines = headers.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| DaemonError::Http("missing HTTP status".to_owned()))?;
        if !(200..300).contains(&status) {
            return Err(DaemonError::HttpStatus(status));
        }
        let header_lines: Vec<(&str, &str)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim(), value.trim()))
            .collect();
        let chunked = header_lines.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
        });
        if chunked {
            // Reverse proxies may re-frame zephyrd answers; zephyrd itself
            // always sends Content-Length. Each read is decoded once, so a
            // body trickled in small segments costs linear work.
            let mut decoder = ChunkedDecoder::default();
            let mut pending = body_bytes;
            loop {
                if decoder.feed(&pending)? {
                    return Ok(decoder.decoded);
                }
                let count = stream.read(&mut buffer)?;
                if count == 0 {
                    return Err(DaemonError::Http("truncated chunked body".to_owned()));
                }
                pending = buffer[..count].to_vec();
                let _ = self.remaining(started)?;
            }
        }
        let content_length = header_lines
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value.parse::<usize>())
            .transpose()
            .map_err(|_| DaemonError::Http("invalid Content-Length".to_owned()))?
            .ok_or_else(|| DaemonError::Http("missing Content-Length".to_owned()))?;
        if content_length > MAX_BODY_SIZE {
            return Err(DaemonError::Http("response body too large".to_owned()));
        }
        while body_bytes.len() < content_length {
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                return Err(DaemonError::Http("truncated response body".to_owned()));
            }
            body_bytes.extend_from_slice(&buffer[..count]);
            let _ = self.remaining(started)?;
        }
        body_bytes.truncate(content_length);
        Ok(body_bytes)
    }

    fn remaining(&self, started: Instant) -> Result<Duration, DaemonError> {
        self.timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(DaemonError::Timeout)
    }
}

fn check_status(status: &str, reason: &str) -> Result<(), DaemonError> {
    if status == "OK" {
        Ok(())
    } else {
        Err(DaemonError::Status {
            status: status.to_owned(),
            reason: reason.to_owned(),
        })
    }
}

/// Longest chunk-size line (size, extensions) accepted.
const MAX_CHUNK_LINE: usize = 1024;

/// Incremental `Transfer-Encoding: chunked` decoder. Bytes are fed as they
/// arrive; consumed input is dropped, so nothing is ever re-parsed.
#[derive(Debug, Default)]
struct ChunkedDecoder {
    /// Undecoded input, starting at a chunk-size line (or the trailer).
    raw: Vec<u8>,
    /// Decoded body so far.
    decoded: Vec<u8>,
    /// The zero-size last chunk was seen; only the trailer remains.
    last_chunk: bool,
}

impl ChunkedDecoder {
    /// Feed bytes; `Ok(true)` once the complete body has been decoded.
    fn feed(&mut self, bytes: &[u8]) -> Result<bool, DaemonError> {
        let malformed = |reason: &str| DaemonError::Http(format!("invalid chunked body: {reason}"));
        self.raw.extend_from_slice(bytes);
        loop {
            if self.last_chunk {
                // trailer-section CRLF: either an empty line right away, or
                // trailer fields ending in an empty line.
                if self.raw.starts_with(b"\r\n") || find_bytes(&self.raw, b"\r\n\r\n").is_some() {
                    return Ok(true);
                }
                if self.raw.len() > MAX_HEADER_SIZE {
                    return Err(malformed("trailer too large"));
                }
                return Ok(false);
            }
            let Some(line_end) = find_bytes(&self.raw, b"\r\n") else {
                if self.raw.len() > MAX_CHUNK_LINE {
                    return Err(malformed("chunk size line too long"));
                }
                return Ok(false);
            };
            let size_text =
                std::str::from_utf8(&self.raw[..line_end]).map_err(|_| malformed("chunk size"))?;
            let size_text = size_text.split(';').next().unwrap_or_default().trim();
            if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(malformed("chunk size"));
            }
            let size = usize::from_str_radix(size_text, 16).map_err(|_| malformed("chunk size"))?;
            if size > MAX_BODY_SIZE || self.decoded.len() + size > MAX_BODY_SIZE {
                return Err(DaemonError::Http("response body too large".to_owned()));
            }
            let data_start = line_end + 2;
            if size == 0 {
                self.raw.drain(..data_start);
                self.last_chunk = true;
                continue;
            }
            let data_end = data_start + size;
            if self.raw.len() < data_end + 2 {
                return Ok(false);
            }
            if &self.raw[data_end..data_end + 2] != b"\r\n" {
                return Err(malformed("chunk data is not followed by CRLF"));
            }
            self.decoded
                .extend_from_slice(&self.raw[data_start..data_end]);
            self.raw.drain(..data_end + 2);
        }
    }
}

/// Decode a complete chunked body, or `Ok(None)` when more bytes are needed.
#[cfg(test)]
fn decode_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>, DaemonError> {
    let mut decoder = ChunkedDecoder::default();
    Ok(decoder.feed(raw)?.then_some(decoder.decoded))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_bodies_decode_incrementally() {
        let raw = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap().unwrap(), b"Wikipedia");
        assert_eq!(decode_chunked(&raw[..10]).unwrap(), None);
        assert!(decode_chunked(b"zz\r\n").is_err());
    }

    #[test]
    fn urls_parse_without_credentials() {
        let url = DaemonUrl::parse("http://127.0.0.1:17767").unwrap();
        assert_eq!(url.path("/json_rpc"), "/json_rpc");
        assert!(DaemonUrl::parse("https://example.com").is_err());
    }

    /// `ZEPH-RS-22`: chunk data must be followed by CRLF, sizes are hex
    /// digits only, and feeding a body byte by byte decodes it exactly once.
    #[test]
    fn zeph_rs_22_chunked_framing_is_strict_and_incremental() {
        assert!(decode_chunked(b"4\r\nWikiXX5\r\npedia\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"+4\r\nWiki\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"\r\nWiki\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(&[b'1'; MAX_CHUNK_LINE + 1]).is_err());
        assert_eq!(
            decode_chunked(b"4\r\nWiki\r\n0\r\nX-Trailer: 1\r\n\r\n")
                .unwrap()
                .unwrap(),
            b"Wiki"
        );
        // Without the final empty line the body is not complete yet.
        assert_eq!(decode_chunked(b"4\r\nWiki\r\n0\r\n").unwrap(), None);

        let mut body = Vec::new();
        let mut expected = Vec::new();
        for index in 0..2_000_u32 {
            let data = index.to_le_bytes();
            body.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
            body.extend_from_slice(&data);
            body.extend_from_slice(b"\r\n");
            expected.extend_from_slice(&data);
        }
        body.extend_from_slice(b"0\r\n\r\n");
        let mut decoder = ChunkedDecoder::default();
        let mut done = false;
        for byte in &body {
            assert!(!done);
            done = decoder.feed(std::slice::from_ref(byte)).unwrap();
            // Consumed input is dropped: the buffer never holds more than one
            // partial chunk.
            assert!(decoder.raw.len() < 16);
        }
        assert!(done);
        assert_eq!(decoder.decoded, expected);
    }

    /// `ZEPH-RS-22`: a daemon URL or Host override cannot inject header lines
    /// or smuggle credentials, queries, or fragments.
    #[test]
    fn zeph_rs_22_daemon_urls_reject_injection() {
        for bad in [
            "http://127.0.0.1:17767/\r\nX-Injected: 1",
            "http://127.0.0.1:17767 /x",
            "http://user:pass@127.0.0.1:17767",
            "http://127.0.0.1:17767/json?x=1",
            "http://127.0.0.1:17767/#frag",
            "http://127.0.0.1\n:17767",
        ] {
            assert!(DaemonUrl::parse(bad).is_err(), "{bad:?}");
        }
        assert!(DaemonUrl::parse("http://node.example:17767/rpc").is_ok());
        let client = DaemonClient::new("http://127.0.0.1:1", Duration::from_millis(50))
            .unwrap()
            .with_host_header("evil\r\nX-Injected: 1");
        assert!(matches!(client.get_info(), Err(DaemonError::Url(_))));
    }

    #[test]
    fn packed_hashes_roundtrip_inside_a_request() {
        let request = GetHashesRequest {
            client: String::new(),
            block_ids: HashList(vec![[1_u8; 32], [2_u8; 32]]),
            start_height: 7,
        };
        let bytes = to_bytes(request.clone()).unwrap().to_vec();
        let decoded: GetHashesRequest = from_bytes(&mut bytes.as_slice()).unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn distribution_prefix_sum_and_fee_priorities() {
        let distribution = OutputDistribution {
            distribution: vec![3, 0, 2, 5],
            ..OutputDistribution::default()
        };
        assert_eq!(distribution.cumulative(), vec![3, 3, 5, 10]);
        let fees = FeeEstimate {
            fee: 1,
            quantization_mask: 1,
            fees: vec![10, 20, 30, 40],
        };
        assert_eq!(fees.base_fee(0), 10);
        assert_eq!(fees.base_fee(3), 30);
        assert_eq!(fees.base_fee(9), 40);
        assert_eq!(FeeEstimate::default().base_fee(1), 300_000);
    }
}
