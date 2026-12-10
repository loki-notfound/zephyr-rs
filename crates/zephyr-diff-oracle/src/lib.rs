//! Self-verifying differential harness for Zephyr Protocol.
//!
//! The harness loads golden vectors captured from a live `zephyrd` RPC and from
//! the read-only C++ reference tree. Assertion helpers compare Rust results
//! byte for byte or atomic unit for atomic unit.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zephyr_crypto::{
    derive_view_tag, from_hex, key_derivation, public_key_from_secret, subaddress_public_keys,
    Address, KeyDerivation, PublicKey, SecretKey, ViewTag,
};
use zephyr_djed::{
    asset_to_zeph_fee, ma_reserve_ratio, moving_average_price, moving_average_reserve_coin_price,
    moving_average_reserve_ratio, moving_average_stable_coin_price, pr_reserve_ratio, reserve_info,
    spot_reserve_ratio, zeph_to_asset_fee, zeph_to_zephrsv, zeph_to_zephusd, zephrsv_to_zeph,
    zephusd_to_zeph, zephusd_to_zyield, zyield_to_zephusd, CirculatingSupply, DjedError,
    ReserveInfo,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::Network;

/// Differential harness errors.
#[derive(Debug, Error)]
pub enum ParityError {
    /// A file could not be read.
    #[error("io error for {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// JSON decoding failed.
    #[error("json error for {path}: {source}")]
    Json {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: serde_json::Error,
    },
    /// A SHA-256 checksum did not match.
    #[error("sha256 mismatch for {name}: expected {expected}, got {actual}")]
    Checksum {
        /// File name.
        name: String,
        /// Expected digest.
        expected: String,
        /// Actual digest.
        actual: String,
    },
    /// Blob bytes diverged from the golden vector.
    #[error("{kind} mismatch at {context}")]
    BlobMismatch {
        /// Block or transaction.
        kind: &'static str,
        /// Human readable context.
        context: String,
    },
    /// A pricing record field diverged.
    #[error("pricing record field {field} mismatch: expected {expected}, got {actual}")]
    PricingRecord {
        /// Field name.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Actual value.
        actual: String,
    },
    /// A Djed value diverged.
    #[error("djed {field} mismatch for {scenario}: expected {expected}, got {actual}")]
    Djed {
        /// Scenario name.
        scenario: String,
        /// Field name.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Actual value.
        actual: String,
    },
    /// The live reference RPC could not be reached.
    #[error("live reference RPC failed: {0}")]
    LiveRpc(String),
    /// A vector was structurally inconsistent.
    #[error("invalid vector: {0}")]
    Invalid(String),
    /// A hex field was malformed.
    #[error("invalid hex for {field}")]
    Hex {
        /// Field name.
        field: &'static str,
    },
    /// A crypto operation failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] zephyr_crypto::CryptoError),
    /// A Djed operation failed.
    #[error("djed error: {0}")]
    DjedOperation(#[from] DjedError),
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> ParityError + '_ {
    move |source| ParityError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn json_error(path: &Path) -> impl FnOnce(serde_json::Error) -> ParityError + '_ {
    move |source| ParityError::Json {
        path: path.to_path_buf(),
        source,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Metadata shared by all vector files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorMetadata {
    /// Where the vector came from.
    pub source: String,
    /// Network name reported by the RPC.
    pub network: String,
    /// Tip height at capture time.
    pub tip_height: u64,
    /// Capture timestamp in Unix seconds.
    pub fetched_at_unix: u64,
    /// Extractor version.
    pub extractor: String,
}

/// A captured block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockVector {
    /// Block height.
    pub height: u64,
    /// Block hash.
    pub hash: String,
    /// Raw block blob as lower-case hex.
    pub blob: String,
    /// Block JSON as returned by `get_block`.
    pub json: String,
    /// SHA-256 of the raw blob.
    pub blob_sha256: String,
    /// Non-coinbase transaction hashes.
    pub tx_hashes: Vec<String>,
    /// Embedded pricing record.
    pub pricing_record: PricingRecord,
}

/// `vectors/devnet_blocks.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocksFile {
    /// Capture metadata.
    pub metadata: VectorMetadata,
    /// Captured blocks ordered by height.
    pub blocks: Vec<BlockVector>,
}

/// A captured transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionVector {
    /// Transaction hash.
    pub tx_hash: String,
    /// Height of the containing block.
    pub block_height: u64,
    /// Timestamp of the containing block.
    pub block_timestamp: u64,
    /// Raw transaction blob as lower-case hex.
    pub as_hex: String,
    /// SHA-256 of the raw blob.
    pub blob_sha256: String,
    /// Coarse classification derived from the asset tags in the outputs.
    pub kind: String,
    /// Asset tags found in the blob.
    pub asset_tags: Vec<String>,
}

/// `vectors/devnet_txs.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionsFile {
    /// Capture metadata.
    pub metadata: VectorMetadata,
    /// Captured transactions.
    pub transactions: Vec<TransactionVector>,
}

/// A header captured for moving-average replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderVector {
    /// Block height.
    pub height: u64,
    /// Block hash.
    pub hash: String,
    /// Previous block hash.
    pub prev_hash: String,
    /// Block timestamp.
    pub timestamp: u64,
    /// Major version.
    pub major_version: u8,
    /// Minor version.
    pub minor_version: u8,
    /// Number of non-coinbase transactions.
    pub num_txes: u64,
    /// Block reward.
    pub reward: u64,
    /// Embedded pricing record.
    pub pricing_record: PricingRecord,
    /// Coinbase transaction hash, used to rebuild the block hashing blob.
    #[serde(default)]
    pub miner_tx_hash: String,
    /// Proof of work nonce.
    #[serde(default)]
    pub nonce: u32,
    /// Difficulty contribution reported by the reference node.
    #[serde(default)]
    pub difficulty: u64,
    /// Cumulative difficulty reported by the reference node.
    #[serde(default)]
    pub cumulative_difficulty: u64,
    /// Wide cumulative difficulty in hexadecimal.
    #[serde(default)]
    pub wide_cumulative_difficulty: String,
    /// Block weight reported by the reference node, `get_block_weight`.
    #[serde(default)]
    pub block_weight: u64,
    /// Long term block weight reported by the reference node,
    /// `get_block_long_term_weight`.
    #[serde(default)]
    pub long_term_weight: u64,
}

/// Live `get_reserve_info` snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReserveInfoVector {
    /// Height reported by the RPC.
    pub height: u64,
    /// Hard-fork version.
    pub hf_version: u8,
    /// Circulating ZPH.
    pub zeph_reserve: String,
    /// Stable coin liabilities.
    pub num_stables: String,
    /// Reserve coins.
    pub num_reserves: String,
    /// Assets in atomic USD units.
    pub assets: String,
    /// Assets using the moving average.
    pub assets_ma: String,
    /// Liabilities.
    pub liabilities: String,
    /// Equity.
    pub equity: String,
    /// Equity using the moving average.
    pub equity_ma: String,
    /// Spot reserve ratio string.
    pub reserve_ratio: String,
    /// Moving average reserve ratio string.
    pub reserve_ratio_ma: String,
    /// Circulating ZYS.
    pub num_zyield: String,
    /// YIELD reserve.
    pub zyield_reserve: String,
    /// Embedded pricing record.
    pub pr: PricingRecord,
}

impl ReserveInfoVector {
    /// Parse a decimal string field.
    pub fn parse(field: &str, value: &str) -> Result<u128, ParityError> {
        value
            .parse()
            .map_err(|_| ParityError::Invalid(format!("{field} is not a decimal integer")))
    }
}

/// `vectors/devnet_ma_window.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaWindowFile {
    /// Capture metadata.
    pub metadata: VectorMetadata,
    /// First captured height.
    pub start_height: u64,
    /// Last captured height.
    pub end_height: u64,
    /// Contiguous headers.
    pub headers: Vec<HeaderVector>,
    /// Tip reserve info.
    pub reserve_info: ReserveInfoVector,
}

/// A wallet subaddress vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubaddressVector {
    /// Major index.
    pub major: u32,
    /// Minor index.
    pub minor: u32,
    /// Derived spend public key.
    pub spend_public: String,
    /// Derived view public key.
    pub view_public: String,
    /// Encoded subaddress.
    pub address: String,
}

/// An integrated address vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegratedAddressVector {
    /// Eight byte payment id as hex.
    pub payment_id: String,
    /// Encoded integrated address.
    pub address: String,
}

/// A scanned output vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputVector {
    /// Output index.
    pub index: u64,
    /// Key derivation.
    pub derivation: String,
    /// One-time output public key.
    pub public_key: String,
    /// Expected view tag.
    pub view_tag: u8,
    /// Expected key image.
    pub key_image: String,
}

/// Transaction-key material used by the output vectors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionKeyVector {
    /// Sender transaction secret key.
    pub tx_secret: String,
    /// Sender transaction public key.
    pub tx_public: String,
}

/// `vectors/wallet_vectors.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletVectorsFile {
    /// Capture metadata.
    pub metadata: VectorMetadata,
    /// Network name.
    pub network: String,
    /// Primary spend secret key.
    pub spend_secret: String,
    /// Primary view secret key.
    pub view_secret: String,
    /// Primary spend public key.
    pub spend_public: String,
    /// Primary view public key.
    pub view_public: String,
    /// Standard address.
    pub standard_address: String,
    /// Derived subaddresses.
    pub subaddresses: Vec<SubaddressVector>,
    /// Integrated addresses.
    pub integrated_addresses: Vec<IntegratedAddressVector>,
    /// Sender transaction key.
    pub tx_key: TransactionKeyVector,
    /// Outputs derived from the primary spend key.
    pub primary_outputs: Vec<OutputVector>,
    /// Outputs derived from the first subaddress.
    pub subaddress_outputs: Vec<OutputVector>,
}

/// Expected Djed outputs for one scenario.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DjedExpectations {
    /// `moving_average_price`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moving_average_price: Option<u64>,
    /// `moving_average_stable_coin_price`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moving_average_stable: Option<u64>,
    /// `moving_average_reserve_coin_price`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moving_average_reserve: Option<u64>,
    /// `moving_average_reserve_ratio`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moving_average_reserve_ratio: Option<u64>,
    /// `zeph_to_zephrsv`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zeph_to_zephrsv: Option<u64>,
    /// `zephrsv_to_zeph`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zephrsv_to_zeph: Option<u64>,
    /// `zeph_to_zephusd`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zeph_to_zephusd: Option<u64>,
    /// `zephusd_to_zeph`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zephusd_to_zeph: Option<u64>,
    /// `zephusd_to_zyield`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zephusd_to_zyield: Option<u64>,
    /// `zyield_to_zephusd`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zyield_to_zephusd: Option<u64>,
    /// `zeph_to_asset_fee`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zeph_to_asset_fee: Option<u64>,
    /// `asset_to_zeph_fee`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_to_zeph_fee: Option<u64>,
    /// `pr_reserve_ratio`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_reserve_ratio: Option<u64>,
    /// `spot_reserve_ratio`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spot_reserve_ratio: Option<f64>,
    /// `ma_reserve_ratio`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ma_reserve_ratio: Option<f64>,
}

/// A synthetic moving average history.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryVector {
    /// Spot prices in chronological order.
    #[serde(default)]
    pub spot: Vec<u64>,
    /// Stable prices in chronological order.
    #[serde(default)]
    pub stable: Vec<u64>,
    /// Reserve prices in chronological order.
    #[serde(default)]
    pub reserve: Vec<u64>,
    /// Reserve ratios in chronological order.
    #[serde(default)]
    pub reserve_ratio: Vec<u64>,
}

impl HistoryVector {
    /// Materialise the history as pricing records.
    #[must_use]
    pub fn records(&self) -> Vec<PricingRecord> {
        let len = self
            .spot
            .len()
            .max(self.stable.len())
            .max(self.reserve.len())
            .max(self.reserve_ratio.len());
        (0..len)
            .map(|index| PricingRecord {
                spot: self.spot.get(index).copied().unwrap_or(0),
                stable: self.stable.get(index).copied().unwrap_or(0),
                reserve: self.reserve.get(index).copied().unwrap_or(0),
                reserve_ratio: self.reserve_ratio.get(index).copied().unwrap_or(0),
                ..PricingRecord::default()
            })
            .collect()
    }
}

/// One Djed parity scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DjedScenario {
    /// Scenario name.
    pub name: String,
    /// Hard-fork version.
    pub hf_version: u8,
    /// Conversion amount in atomic units.
    pub amount: u64,
    /// Exchange rate used for fee conversion.
    pub fee_exchange_rate: u64,
    /// Pricing record.
    pub pricing_record: PricingRecord,
    /// Circulating supply.
    pub supply: CirculatingSupply,
    /// Optional moving average history.
    #[serde(default)]
    pub history: HistoryVector,
    /// Expected outputs.
    pub expected: DjedExpectations,
}

/// `vectors/djed_vectors.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DjedFile {
    /// Capture metadata.
    pub metadata: VectorMetadata,
    /// Scenarios.
    pub scenarios: Vec<DjedScenario>,
}

/// A loader rooted at the repository `vectors` directory.
#[derive(Debug, Clone)]
pub struct Vectors {
    root: PathBuf,
}

impl Vectors {
    /// Locate the vectors directory.
    pub fn locate() -> Result<Self, ParityError> {
        if let Ok(path) = std::env::var("ZEPHYR_VECTORS_DIR") {
            return Ok(Self {
                root: PathBuf::from(path),
            });
        }
        Ok(Self {
            root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"),
        })
    }

    /// Build a loader for an explicit directory.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Directory in use.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Load one typed JSON file.
    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<T, ParityError> {
        let path = self.root.join(name);
        let bytes = std::fs::read(&path).map_err(io_error(&path))?;
        serde_json::from_slice(&bytes).map_err(json_error(&path))
    }

    /// Load `devnet_blocks.json`.
    pub fn blocks(&self) -> Result<BlocksFile, ParityError> {
        self.load("devnet_blocks.json")
    }

    /// Load `devnet_txs.json`.
    pub fn transactions(&self) -> Result<TransactionsFile, ParityError> {
        self.load("devnet_txs.json")
    }

    /// Load `devnet_ma_window.json`.
    pub fn ma_window(&self) -> Result<MaWindowFile, ParityError> {
        self.load("devnet_ma_window.json")
    }

    /// Load `wallet_vectors.json`.
    pub fn wallet(&self) -> Result<WalletVectorsFile, ParityError> {
        self.load("wallet_vectors.json")
    }

    /// Load `djed_vectors.json`.
    pub fn djed(&self) -> Result<DjedFile, ParityError> {
        self.load("djed_vectors.json")
    }

    /// Verify every entry in `SHA256SUMS`.
    pub fn verify_checksums(&self) -> Result<usize, ParityError> {
        let path = self.root.join("SHA256SUMS");
        let text = std::fs::read_to_string(&path).map_err(io_error(&path))?;
        let mut verified = 0;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let mut parts = line.split_whitespace();
            let expected = parts
                .next()
                .ok_or_else(|| ParityError::Invalid("checksum line".to_owned()))?;
            let name = parts
                .next()
                .ok_or_else(|| ParityError::Invalid("checksum file name".to_owned()))?;
            let file = self.root.join(name);
            let bytes = std::fs::read(&file).map_err(io_error(&file))?;
            let actual = sha256_hex(&bytes);
            if actual != expected {
                return Err(ParityError::Checksum {
                    name: name.to_owned(),
                    expected: expected.to_owned(),
                    actual,
                });
            }
            verified += 1;
        }
        Ok(verified)
    }
}

/// Compare a captured block blob with a produced blob.
pub fn assert_block_parity(expected: &BlockVector, actual: &[u8]) -> Result<(), ParityError> {
    let actual_hex = to_hex(actual);
    if actual_hex != expected.blob {
        return Err(ParityError::BlobMismatch {
            kind: "block",
            context: format!("height {}", expected.height),
        });
    }
    let digest = sha256_hex(actual);
    if digest != expected.blob_sha256 {
        return Err(ParityError::Checksum {
            name: format!("block {}", expected.height),
            expected: expected.blob_sha256.clone(),
            actual: digest,
        });
    }
    Ok(())
}

/// Compare a captured transaction blob with a produced blob.
pub fn assert_tx_parity(expected: &TransactionVector, actual: &[u8]) -> Result<(), ParityError> {
    let actual_hex = to_hex(actual);
    if actual_hex != expected.as_hex {
        return Err(ParityError::BlobMismatch {
            kind: "transaction",
            context: expected.tx_hash.clone(),
        });
    }
    let digest = sha256_hex(actual);
    if digest != expected.blob_sha256 {
        return Err(ParityError::Checksum {
            name: expected.tx_hash.clone(),
            expected: expected.blob_sha256.clone(),
            actual: digest,
        });
    }
    Ok(())
}

/// Compare every pricing record field.
pub fn assert_pricing_record_parity(
    expected: &PricingRecord,
    actual: &PricingRecord,
) -> Result<(), ParityError> {
    let fields: [(&'static str, u64, u64); 10] = [
        ("spot", expected.spot, actual.spot),
        (
            "moving_average",
            expected.moving_average,
            actual.moving_average,
        ),
        ("stable", expected.stable, actual.stable),
        ("stable_ma", expected.stable_ma, actual.stable_ma),
        ("reserve", expected.reserve, actual.reserve),
        ("reserve_ma", expected.reserve_ma, actual.reserve_ma),
        (
            "reserve_ratio",
            expected.reserve_ratio,
            actual.reserve_ratio,
        ),
        (
            "reserve_ratio_ma",
            expected.reserve_ratio_ma,
            actual.reserve_ratio_ma,
        ),
        ("yield_price", expected.yield_price, actual.yield_price),
        ("timestamp", expected.timestamp, actual.timestamp),
    ];
    for (field, expected_value, actual_value) in fields {
        if expected_value != actual_value {
            return Err(ParityError::PricingRecord {
                field,
                expected: expected_value.to_string(),
                actual: actual_value.to_string(),
            });
        }
    }
    if expected.signature != actual.signature {
        return Err(ParityError::PricingRecord {
            field: "signature",
            expected: to_hex(&expected.signature),
            actual: to_hex(&actual.signature),
        });
    }
    Ok(())
}

/// Verify one Djed scenario against the Rust implementation.
pub fn assert_djed_parity(scenario: &DjedScenario) -> Result<(), ParityError> {
    let history = scenario.history.records();
    let pr = &scenario.pricing_record;
    let supply = &scenario.supply;
    let expected = &scenario.expected;
    let checks: Vec<(&'static str, Option<u64>, u64)> = vec![
        (
            "moving_average_price",
            expected.moving_average_price,
            moving_average_price(&history, pr.spot),
        ),
        (
            "moving_average_stable",
            expected.moving_average_stable,
            moving_average_stable_coin_price(&history, pr.stable),
        ),
        (
            "moving_average_reserve",
            expected.moving_average_reserve,
            moving_average_reserve_coin_price(&history, pr.reserve),
        ),
        (
            "moving_average_reserve_ratio",
            expected.moving_average_reserve_ratio,
            moving_average_reserve_ratio(&history, pr.reserve_ratio),
        ),
        (
            "zeph_to_zephrsv",
            expected.zeph_to_zephrsv,
            zeph_to_zephrsv(scenario.amount, pr, scenario.hf_version),
        ),
        (
            "zephrsv_to_zeph",
            expected.zephrsv_to_zeph,
            zephrsv_to_zeph(scenario.amount, pr, scenario.hf_version),
        ),
        (
            "zeph_to_zephusd",
            expected.zeph_to_zephusd,
            zeph_to_zephusd(scenario.amount, pr, scenario.hf_version),
        ),
        (
            "zephusd_to_zeph",
            expected.zephusd_to_zeph,
            zephusd_to_zeph(scenario.amount, pr, scenario.hf_version),
        ),
        (
            "zephusd_to_zyield",
            expected.zephusd_to_zyield,
            zephusd_to_zyield(scenario.amount, pr),
        ),
        (
            "zyield_to_zephusd",
            expected.zyield_to_zephusd,
            zyield_to_zephusd(scenario.amount, pr),
        ),
        (
            "zeph_to_asset_fee",
            expected.zeph_to_asset_fee,
            zeph_to_asset_fee(scenario.amount, scenario.fee_exchange_rate),
        ),
        (
            "asset_to_zeph_fee",
            expected.asset_to_zeph_fee,
            asset_to_zeph_fee(scenario.amount, scenario.fee_exchange_rate),
        ),
        (
            "pr_reserve_ratio",
            expected.pr_reserve_ratio,
            pr_reserve_ratio(supply, pr.spot),
        ),
    ];

    for (field, expected_value, actual) in checks {
        if let Some(expected_value) = expected_value {
            if expected_value != actual {
                return Err(ParityError::Djed {
                    scenario: scenario.name.clone(),
                    field,
                    expected: expected_value.to_string(),
                    actual: actual.to_string(),
                });
            }
        }
    }

    if let Some(expected_ratio) = expected.spot_reserve_ratio {
        let actual = spot_reserve_ratio(supply, pr);
        if !close_enough(expected_ratio, actual) {
            return Err(ParityError::Djed {
                scenario: scenario.name.clone(),
                field: "spot_reserve_ratio",
                expected: expected_ratio.to_string(),
                actual: actual.to_string(),
            });
        }
    }
    if let Some(expected_ratio) = expected.ma_reserve_ratio {
        let actual = ma_reserve_ratio(supply, pr);
        if !close_enough(expected_ratio, actual) {
            return Err(ParityError::Djed {
                scenario: scenario.name.clone(),
                field: "ma_reserve_ratio",
                expected: expected_ratio.to_string(),
                actual: actual.to_string(),
            });
        }
    }
    Ok(())
}

fn close_enough(expected: f64, actual: f64) -> bool {
    if expected == actual {
        return true;
    }
    let scale = expected.abs().max(actual.abs()).max(1.0);
    (expected - actual).abs() <= scale * 1e-12
}

/// Recompute the reserve snapshot exposed by `get_reserve_info`.
pub fn reserve_info_from_vector(vector: &ReserveInfoVector) -> Result<ReserveInfo, ParityError> {
    let supply = CirculatingSupply {
        zeph: u64::try_from(ReserveInfoVector::parse(
            "zeph_reserve",
            &vector.zeph_reserve,
        )?)
        .map_err(|_| ParityError::Invalid("zeph_reserve does not fit u64".to_owned()))?,
        stables: u64::try_from(ReserveInfoVector::parse(
            "num_stables",
            &vector.num_stables,
        )?)
        .map_err(|_| ParityError::Invalid("num_stables does not fit u64".to_owned()))?,
        reserves: u64::try_from(ReserveInfoVector::parse(
            "num_reserves",
            &vector.num_reserves,
        )?)
        .map_err(|_| ParityError::Invalid("num_reserves does not fit u64".to_owned()))?,
        yield_coins: u64::try_from(ReserveInfoVector::parse("num_zyield", &vector.num_zyield)?)
            .map_err(|_| ParityError::Invalid("num_zyield does not fit u64".to_owned()))?,
        yield_reserve: u64::try_from(ReserveInfoVector::parse(
            "zyield_reserve",
            &vector.zyield_reserve,
        )?)
        .map_err(|_| ParityError::Invalid("zyield_reserve does not fit u64".to_owned()))?,
    };
    Ok(reserve_info(&supply, &vector.pr, &[], vector.hf_version))
}

/// Optional live C++ RPC client. It shells out to `curl` so the harness has no
/// TLS dependency; tests only use it when `ZEPHYR_REF_RPC_URL` is set.
#[derive(Debug, Clone)]
pub struct LiveRefClient {
    url: String,
}

impl LiveRefClient {
    /// Build a client from `ZEPHYR_REF_RPC_URL`, if present.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        std::env::var("ZEPHYR_REF_RPC_URL")
            .ok()
            .map(|url| Self { url })
    }

    /// Build a client for an explicit URL.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into() }
    }

    /// Call a JSON-RPC method and return the `result` object.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, ParityError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "zephyr-diff-oracle",
            "method": method,
            "params": params,
        });
        let output = Command::new("curl")
            .arg("-sS")
            .arg("-m")
            .arg("60")
            .arg("-X")
            .arg("POST")
            .arg(&self.url)
            .arg("-H")
            .arg("Content-Type: application/json")
            .arg("-d")
            .arg(body.to_string())
            .output()
            .map_err(|error| ParityError::LiveRpc(error.to_string()))?;
        if !output.status.success() {
            return Err(ParityError::LiveRpc(format!(
                "curl exited with {}",
                output.status
            )));
        }
        let value: Value = serde_json::from_slice(&output.stdout)
            .map_err(|error| ParityError::LiveRpc(error.to_string()))?;
        value
            .get("result")
            .cloned()
            .ok_or_else(|| ParityError::LiveRpc("response has no result".to_owned()))
    }

    /// Compare a golden block blob against the live reference node.
    pub fn assert_live_block_parity(&self, expected: &BlockVector) -> Result<(), ParityError> {
        let result = self.call(
            "get_block",
            serde_json::json!({"height": expected.height, "decode_as_json": false}),
        )?;
        let blob = result
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| ParityError::LiveRpc("get_block has no blob".to_owned()))?;
        let bytes = from_hex(blob).map_err(|_| ParityError::Hex {
            field: "block.blob",
        })?;
        assert_block_parity(expected, &bytes)
    }
}

/// Encode bytes as lower-case hex.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Recompute a view tag and derived address from wallet vectors.
pub fn check_wallet_vector(vectors: &WalletVectorsFile) -> Result<(), ParityError> {
    let spend_secret = SecretKey(
        from_hex(&vectors.spend_secret)
            .map_err(|_| ParityError::Hex {
                field: "spend_secret",
            })?
            .try_into()
            .map_err(|_| ParityError::Hex {
                field: "spend_secret",
            })?,
    );
    let view_secret = SecretKey(
        from_hex(&vectors.view_secret)
            .map_err(|_| ParityError::Hex {
                field: "view_secret",
            })?
            .try_into()
            .map_err(|_| ParityError::Hex {
                field: "view_secret",
            })?,
    );
    let spend_public = public_key_from_secret(&spend_secret);
    let view_public = public_key_from_secret(&view_secret);
    if to_hex(&spend_public.0) != vectors.spend_public {
        return Err(ParityError::Invalid("spend public key mismatch".to_owned()));
    }
    if to_hex(&view_public.0) != vectors.view_public {
        return Err(ParityError::Invalid("view public key mismatch".to_owned()));
    }
    let network = Network::parse(&vectors.network)
        .ok_or_else(|| ParityError::Invalid("unknown wallet network".to_owned()))?;
    let standard = Address {
        network,
        kind: zephyr_crypto::AddressKind::Standard,
        spend: spend_public,
        view: view_public,
        payment_id: None,
    };
    if standard.encode() != vectors.standard_address {
        return Err(ParityError::Invalid("standard address mismatch".to_owned()));
    }
    let decoded = Address::decode(&vectors.standard_address)?;
    if decoded.spend != spend_public || decoded.view != view_public {
        return Err(ParityError::Invalid(
            "decoded standard address mismatch".to_owned(),
        ));
    }

    for subaddress in &vectors.subaddresses {
        let (d, c) = subaddress_public_keys(
            &spend_public,
            &view_secret,
            subaddress.major,
            subaddress.minor,
        )?;
        if to_hex(&d.0) != subaddress.spend_public || to_hex(&c.0) != subaddress.view_public {
            return Err(ParityError::Invalid(format!(
                "subaddress {}/{} keys mismatch",
                subaddress.major, subaddress.minor
            )));
        }
        let address = Address {
            network,
            kind: zephyr_crypto::AddressKind::Subaddress,
            spend: d,
            view: c,
            payment_id: None,
        };
        if address.encode() != subaddress.address {
            return Err(ParityError::Invalid(format!(
                "subaddress {}/{} address mismatch",
                subaddress.major, subaddress.minor
            )));
        }
    }

    for integrated in &vectors.integrated_addresses {
        let payment_id: [u8; 8] = from_hex(&integrated.payment_id)
            .map_err(|_| ParityError::Hex {
                field: "payment_id",
            })?
            .try_into()
            .map_err(|_| ParityError::Hex {
                field: "payment_id",
            })?;
        let address = Address {
            network,
            kind: zephyr_crypto::AddressKind::Integrated,
            spend: spend_public,
            view: view_public,
            payment_id: Some(payment_id),
        };
        if address.encode() != integrated.address {
            return Err(ParityError::Invalid(
                "integrated address mismatch".to_owned(),
            ));
        }
    }

    let tx_public = PublicKey(
        from_hex(&vectors.tx_key.tx_public)
            .map_err(|_| ParityError::Hex { field: "tx_public" })?
            .try_into()
            .map_err(|_| ParityError::Hex { field: "tx_public" })?,
    );
    let derivation = key_derivation(&tx_public, &view_secret)?;
    if to_hex(&derivation.0) != vectors.primary_outputs[0].derivation {
        return Err(ParityError::Invalid("derivation mismatch".to_owned()));
    }
    for output in &vectors.primary_outputs {
        check_output(output, &derivation)?;
    }

    let (subaddress_spend, _) = subaddress_public_keys(
        &spend_public,
        &view_secret,
        vectors.subaddresses[0].major,
        vectors.subaddresses[0].minor,
    )?;
    let subaddress_derivation = key_derivation(&tx_public, &view_secret)?;
    for output in &vectors.subaddress_outputs {
        let expected_key = zephyr_crypto::derive_public_key(
            &subaddress_derivation,
            output.index,
            &subaddress_spend,
        )?;
        if to_hex(&expected_key.0) != output.public_key {
            return Err(ParityError::Invalid(
                "subaddress output mismatch".to_owned(),
            ));
        }
        check_output(output, &subaddress_derivation)?;
    }
    Ok(())
}

fn check_output(output: &OutputVector, derivation: &KeyDerivation) -> Result<(), ParityError> {
    let tag: ViewTag = derive_view_tag(derivation, output.index);
    if tag.0 != output.view_tag {
        return Err(ParityError::Invalid(format!(
            "view tag mismatch at output {}",
            output.index
        )));
    }
    let key_image =
        from_hex(&output.key_image).map_err(|_| ParityError::Hex { field: "key_image" })?;
    if key_image.len() != 32 {
        return Err(ParityError::Invalid("key image length".to_owned()));
    }
    Ok(())
}
