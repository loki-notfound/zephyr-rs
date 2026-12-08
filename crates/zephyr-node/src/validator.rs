//! Deterministic Zephyr block, transaction, oracle, and Djed validation.
//!
//! The validator mirrors the consensus relevant half of
//! `Blockchain::handle_block_to_main_chain` in
//! `../reference/zephyr/src/cryptonote_core/blockchain.cpp`:
//!
//! - header hard fork version and previous block linkage,
//! - median timestamp bounds and the two hour future limit,
//! - pricing record structure, RSA-512 signature, and derived moving averages,
//! - coinbase prevalidation,
//! - transaction asset classification, conversion pricing record references,
//!   converted amount parity, and the Djed reserve ratio rules.
//!
//! RandomX proof of work is intentionally isolated behind the optional
//! `pow-verify` Cargo feature. With the feature off, which is the default used
//! for golden replay and regtest fixed difficulty, `validate_block` reports
//! `pow_checked = false` and never pretends that proof of work was verified.
//! With the feature on a [`PowVerifier`] backend must be installed with
//! [`BlockValidator::with_pow`]. The repository does not ship a RandomX backend
//! yet; the trait is the exact seam where one plugs in.

use std::collections::{BTreeMap, HashMap, HashSet};

use thiserror::Error;
use zephyr_djed::{
    fee_in_asset_equivalent, fee_in_zeph_equivalent, ma_reserve_ratio, moving_average_price,
    moving_average_reserve_coin_price, moving_average_reserve_ratio,
    moving_average_stable_coin_price, pr_reserve_ratio, reserve_coin_price, reserve_info,
    reserve_ratio_satisfied, stable_coin_price, tx_pr_height_valid, yield_coin_price,
    zeph_to_zephrsv, zeph_to_zephusd, zeph_yield_reward, zephrsv_to_zeph, zephusd_to_zeph,
    zephusd_to_zyield, zyield_to_zephusd, CirculatingSupply, ReserveInfo, TransactionType, COIN,
    MOVING_AVERAGE_WINDOW,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::{
    fork_version_for_height, HF_VERSION_AUDIT, HF_VERSION_AUDIT_EXTENSION, HF_VERSION_DJED,
    HF_VERSION_PAUSE, HF_VERSION_PR_UPDATE, HF_VERSION_V11, HF_VERSION_V5, HF_VERSION_V6,
};
use zephyr_primitives::{
    cn_fast_hash, pricing_record_size, tree_hash, Asset, Block, BlockHeader, Network, Transaction,
    TxIn, TxOutTarget, Writer, NULL_HASH,
};

use crate::storage::{Hash32, ReserveSnapshot};

/// Number of recent timestamps used by the median timestamp rule.
pub const TIMESTAMP_CHECK_WINDOW: usize = 60;
/// Maximum number of seconds a block timestamp may lead local time.
pub const BLOCK_FUTURE_TIME_LIMIT: u64 = 2 * 60 * 60;
/// Unlock window applied to every coinbase output.
pub const MINED_MONEY_UNLOCK_WINDOW: u64 = 60;
/// Minimum borrow threshold for the yield reward, twice `COIN`.
const YIELD_REWARD_RESERVE_RATIO_MIN: u64 = 2 * COIN;

/// Errors returned by the consensus validator.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// The block major version does not match the hard fork schedule.
    #[error(
        "block version {actual} does not match hard fork version {expected} at height {height}"
    )]
    VersionMismatch {
        /// Height being validated.
        height: u64,
        /// Expected version.
        expected: u8,
        /// Version carried by the block.
        actual: u8,
    },
    /// The previous block id does not match the parent.
    #[error("previous block id does not match the parent at height {0}")]
    LinkMismatch(u64),
    /// A required height continuity link is missing.
    #[error("block at height {height} does not extend parent height {parent}")]
    HeightGap {
        /// Height being validated.
        height: u64,
        /// Parent height.
        parent: u64,
    },
    /// The block timestamp is below the median of recent blocks.
    #[error("block timestamp {timestamp} is below the median {median}")]
    TimestampTooOld {
        /// Block timestamp.
        timestamp: u64,
        /// Median timestamp.
        median: u64,
    },
    /// The block timestamp is too far in the future.
    #[error("block timestamp {timestamp} is more than {limit} seconds in the future")]
    TimestampTooNew {
        /// Block timestamp.
        timestamp: u64,
        /// Configured future limit.
        limit: u64,
    },
    /// The pricing record failed structural validation.
    #[error("invalid pricing record: {0}")]
    PricingRecord(String),
    /// The pricing record signature failed verification.
    #[error("pricing record signature verification failed: {0}")]
    OracleSignature(String),
    /// A derived Djed value did not match the pricing record.
    #[error("pricing record field {field} is {actual}, expected {expected}")]
    PricingFieldMismatch {
        /// Field name.
        field: &'static str,
        /// Expected value.
        expected: u64,
        /// Actual value.
        actual: u64,
    },
    /// The pricing record timestamp is out of bounds.
    #[error("pricing record timestamp {record} is invalid for block {block}")]
    PricingTimestamp {
        /// Pricing record timestamp.
        record: u64,
        /// Block timestamp.
        block: u64,
    },
    /// The coinbase transaction is malformed.
    #[error("invalid miner transaction: {0}")]
    MinerTransaction(&'static str),
    /// A block transaction is missing.
    #[error("missing transaction {0}")]
    MissingTransaction(String),
    /// A transaction hash does not match its blob.
    #[error("transaction hash mismatch for {0}")]
    TransactionHash(String),
    /// A transaction is structurally invalid.
    #[error("invalid transaction {0}: {1}")]
    Transaction(String, String),
    /// A conversion transaction references an unknown pricing record.
    #[error("transaction {tx} references unavailable pricing record height {height}")]
    PricingRecordUnavailable {
        /// Transaction hash.
        tx: String,
        /// Referenced height.
        height: u64,
    },
    /// A conversion minted amount does not match the reference formula.
    #[error("transaction {tx} minted {actual}, expected {expected}")]
    MintedAmountMismatch {
        /// Transaction hash.
        tx: String,
        /// Expected amount.
        expected: u64,
        /// Actual amount.
        actual: u64,
    },
    /// The Djed reserve ratio rules rejected a transaction.
    #[error("transaction {tx} violates the Djed reserve ratio: {reason}")]
    ReserveRatio {
        /// Transaction hash.
        tx: String,
        /// Reason reported by the Djed helpers.
        reason: String,
    },
    /// A block contains transactions during the pause hard fork.
    #[error("non-empty block during the pause hard fork")]
    PausedFork,
    /// An audit transaction appeared outside the audit window.
    #[error("audit transaction at height {0} outside the audit window")]
    AuditTransaction(u64),
    /// A non-audit transaction appeared during the audit window.
    #[error("non-audit transaction at height {0} during the audit window")]
    NonAuditTransaction(u64),
    /// Difficulty cannot be computed because no policy was configured.
    #[error("dynamic difficulty retarget is not configured")]
    DifficultyUnavailable,
    /// Proof of work verification is enabled but no backend is installed.
    #[error("proof of work verification is enabled but no backend is installed")]
    PowBackendUnavailable,
    /// Proof of work verification failed.
    #[error("proof of work verification failed: {0}")]
    PowFailed(String),
    /// Reserve arithmetic would overflow.
    #[error("reserve arithmetic overflow: {0}")]
    ReserveOverflow(&'static str),
}

/// A previous block link used during validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainLink {
    /// Parent height.
    pub height: u64,
    /// Parent block id.
    pub hash: Hash32,
    /// Parent timestamp.
    pub timestamp: u64,
    /// Parent cumulative difficulty.
    pub cumulative_difficulty: u128,
}

/// Whether a transaction's converted amount could be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PricingRecordSource {
    /// The transaction does not need a pricing record.
    NotRequired,
    /// The referenced pricing record was available and the amount was checked.
    Resolved,
    /// The referenced pricing record was unavailable and the amount was not
    /// checked. This is only accepted when strict reference checking is off.
    Unavailable,
}

/// Transaction classification produced by the asset audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxClassification {
    /// Plain transfer within one asset.
    Transfer(Asset),
    /// A Djed conversion between two assets.
    Conversion(TransactionType),
    /// An audit transaction from a legacy asset to its current name.
    Audit(Asset),
}

/// Result of validating one non-coinbase transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutcome {
    /// Transaction classification.
    pub classification: TxClassification,
    /// Source asset.
    pub source: Asset,
    /// Destination asset.
    pub destination: Asset,
    /// Amount burnt by a conversion.
    pub amount_burnt: u64,
    /// Amount minted by a conversion.
    pub amount_minted: u64,
    /// Whether the referenced pricing record was resolved.
    pub pricing_record: PricingRecordSource,
    /// Reserve supply change implied by the transaction.
    pub delta: ReserveDelta,
}

/// Signed reserve supply change implied by conversions and block rewards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReserveDelta {
    /// Circulating ZPH, or the DJED reserve in the legacy naming.
    pub zeph: i128,
    /// Circulating ZSD.
    pub stables: i128,
    /// Circulating ZRS.
    pub reserves: i128,
    /// Circulating ZYS.
    pub yield_coins: i128,
    /// YIELD reserve backing ZYS.
    pub yield_reserve: i128,
}

impl ReserveDelta {
    /// Add the supply change from a conversion, mirroring the LMDB supply
    /// updates in `db_lmdb.cpp` for the audit era.
    pub fn add_conversion(&mut self, tx_type: TransactionType, burnt: u64, minted: u64) {
        let burnt = i128::from(burnt);
        let minted = i128::from(minted);
        match tx_type {
            TransactionType::MintYield => {
                self.yield_reserve += burnt;
                self.yield_coins += minted;
            }
            TransactionType::RedeemYield => {
                self.yield_coins -= burnt;
                self.yield_reserve -= minted;
            }
            TransactionType::MintStable => {
                self.zeph += burnt;
                self.stables += minted;
            }
            TransactionType::RedeemStable => {
                self.stables -= burnt;
                self.zeph -= minted;
            }
            TransactionType::MintReserve => {
                self.zeph += burnt;
                self.reserves += minted;
            }
            TransactionType::RedeemReserve => {
                self.reserves -= burnt;
                self.zeph -= minted;
            }
        }
    }

    /// Add the reserve reward accounting for one block.
    pub fn add_rewards(&mut self, rewards: &BlockRewards) {
        self.zeph += i128::from(rewards.reserve_reward);
        self.stables += i128::from(rewards.yield_reward_zsd);
        self.yield_reserve += i128::from(rewards.yield_reward_zsd);
    }

    /// Apply the delta to a supply snapshot, clamping underflows to zero the
    /// way the LMDB supply tally does.
    pub fn apply(&self, supply: &CirculatingSupply) -> Result<CirculatingSupply, ValidationError> {
        Ok(CirculatingSupply {
            zeph: settle("zeph", i128::from(supply.zeph) + self.zeph)?,
            stables: settle("stables", i128::from(supply.stables) + self.stables)?,
            reserves: settle("reserves", i128::from(supply.reserves) + self.reserves)?,
            yield_coins: settle(
                "yield_coins",
                i128::from(supply.yield_coins) + self.yield_coins,
            )?,
            yield_reserve: settle(
                "yield_reserve",
                i128::from(supply.yield_reserve) + self.yield_reserve,
            )?,
        })
    }
}

fn settle(field: &'static str, value: i128) -> Result<u64, ValidationError> {
    if value < 0 {
        return Ok(0);
    }
    u64::try_from(value).map_err(|_| ValidationError::ReserveOverflow(field))
}

/// Reward split for a block, matching the C++ reserve and yield accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockRewards {
    /// Base emission reward.
    pub base_reward: u64,
    /// ZPH moved into the DJED reserve.
    pub reserve_reward: u64,
    /// ZSD moved into the YIELD reserve.
    pub yield_reward_zsd: u64,
}

impl BlockRewards {
    /// Split a base reward exactly like `handle_block_to_main_chain`.
    #[must_use]
    pub fn split(base_reward: u64, hf_version: u8, pricing_record: &PricingRecord) -> Self {
        let mut rewards = Self {
            base_reward,
            reserve_reward: 0,
            yield_reward_zsd: 0,
        };
        if hf_version >= HF_VERSION_DJED {
            rewards.reserve_reward = zephyr_djed::reserve_reward(base_reward, hf_version);
        }
        if hf_version >= HF_VERSION_V6 {
            let yield_reward_in_zeph = zeph_yield_reward(base_reward);
            rewards.reserve_reward += yield_reward_in_zeph;
            if !pricing_record.has_missing_rates(hf_version)
                && pricing_record.reserve_ratio > YIELD_REWARD_RESERVE_RATIO_MIN
                && pricing_record.reserve_ratio_ma > YIELD_REWARD_RESERVE_RATIO_MIN
            {
                rewards.yield_reward_zsd =
                    zeph_to_zephusd(yield_reward_in_zeph, pricing_record, hf_version);
            }
        }
        rewards
    }
}

/// Inputs needed to validate one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationContext<'a> {
    /// Height being validated.
    pub height: u64,
    /// Parent link, if the parent is known.
    pub parent: Option<ChainLink>,
    /// Timestamps of up to the last 60 blocks, oldest first.
    pub recent_timestamps: &'a [u64],
    /// Pricing record history, oldest first.
    pub pricing_history: &'a [PricingRecord],
    /// Pricing records addressed by conversion transactions.
    pub referenced_pricing: &'a HashMap<u64, PricingRecord>,
    /// Current reserve supply, when known.
    pub supply: Option<&'a CirculatingSupply>,
    /// Non-coinbase transactions keyed by hash.
    pub transactions: &'a HashMap<Hash32, Transaction>,
    /// Base reward, when known from a golden header.
    pub base_reward: Option<u64>,
    /// Serialized block weight.
    pub block_weight: u64,
    /// Current wall clock, or `None` to skip the future limit in replay.
    pub now: Option<u64>,
}

/// Result of validating a header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHeader {
    /// Hard fork version in force.
    pub hf_version: u8,
    /// Decoded pricing record, if the header carries one.
    pub pricing_record: Option<PricingRecord>,
}

/// Result of validating a full block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBlock {
    /// Block id.
    pub id: Hash32,
    /// Block height.
    pub height: u64,
    /// Cumulative difficulty through this block.
    pub cumulative_difficulty: u128,
    /// Difficulty contribution of the block.
    pub difficulty: u64,
    /// Decoded pricing record.
    pub pricing_record: Option<PricingRecord>,
    /// Supply change from transactions and rewards.
    pub reserve_delta: ReserveDelta,
    /// Reserve state after the block, when the supply and reward were known.
    pub reserve_state: Option<CirculatingSupply>,
    /// Transaction outcomes in block order.
    pub tx_outcomes: Vec<TxOutcome>,
    /// Whether proof of work was verified in this build.
    pub pow_checked: bool,
}

/// Oracle configuration and replay policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorConfig {
    /// Network whose hard fork schedule applies.
    pub network: Network,
    /// Hard fork override, required for networks with no static schedule.
    pub hf_override: Option<u8>,
    /// PEM encoded oracle public key.
    pub oracle_public_key: String,
    /// Whether pricing record signatures must verify.
    pub verify_oracle_signature: bool,
    /// Fixed difficulty used by replay and regtest.
    pub fixed_difficulty: Option<u64>,
    /// Whether a block must directly extend the parent height.
    pub require_contiguous: bool,
    /// Whether a conversion must resolve its referenced pricing record.
    pub strict_pricing_references: bool,
    /// Whether a block may carry no pricing record at all.
    pub allow_empty_pricing_record: bool,
}

impl ValidatorConfig {
    /// Replay configuration for a captured mainnet chain.
    #[must_use]
    pub fn replay(network: Network, oracle_public_key: impl Into<String>) -> Self {
        Self {
            network,
            hf_override: None,
            oracle_public_key: oracle_public_key.into(),
            verify_oracle_signature: true,
            fixed_difficulty: Some(1),
            require_contiguous: false,
            strict_pricing_references: false,
            allow_empty_pricing_record: false,
        }
    }

    /// Configuration using the static network oracle key.
    #[must_use]
    pub fn for_network(network: Network) -> Self {
        Self::replay(network, network.config().oracle_public_key)
    }

    /// Hard fork version for a height.
    #[must_use]
    pub fn hf_version(&self, height: u64) -> u8 {
        self.hf_override
            .unwrap_or_else(|| fork_version_for_height(self.network, height))
    }
}

impl Default for ValidatorConfig {
    fn default() -> Self {
        Self::for_network(Network::Mainnet)
    }
}

/// Optional proof of work backend.
///
/// A RandomX implementation implements this trait and is installed with
/// [`BlockValidator::with_pow`]. The trait takes the serialized hashing blob,
/// the expected difficulty, and the block height so the backend can select the
/// correct RandomX seed.
pub trait PowVerifier {
    /// Verify the proof of work for a block.
    fn verify(
        &self,
        hashing_blob: &[u8],
        difficulty: u64,
        height: u64,
    ) -> Result<(), ValidationError>;
}

/// A structural verifier for regtest fixed difficulty one.
///
/// This backend accepts only difficulty one, where the target is the maximum
/// 256 bit value and therefore every hash passes. It is not RandomX and must
/// not be used for a live network.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedDifficultyVerifier;

impl PowVerifier for FixedDifficultyVerifier {
    fn verify(
        &self,
        _hashing_blob: &[u8],
        difficulty: u64,
        _height: u64,
    ) -> Result<(), ValidationError> {
        if difficulty == 1 {
            Ok(())
        } else {
            Err(ValidationError::PowFailed(format!(
                "fixed difficulty verifier only accepts difficulty one, got {difficulty}"
            )))
        }
    }
}

/// The consensus validator.
pub struct BlockValidator {
    config: ValidatorConfig,
    pow: Option<Box<dyn PowVerifier + Send + Sync>>,
}

impl BlockValidator {
    /// Build a validator from a configuration.
    #[must_use]
    pub fn new(config: ValidatorConfig) -> Self {
        Self { config, pow: None }
    }

    /// Install a proof of work backend. It is only consulted when the
    /// `pow-verify` Cargo feature is enabled.
    #[must_use]
    pub fn with_pow(mut self, pow: Box<dyn PowVerifier + Send + Sync>) -> Self {
        self.pow = Some(pow);
        self
    }

    /// Configuration in use.
    #[must_use]
    pub fn config(&self) -> &ValidatorConfig {
        &self.config
    }

    /// Compute the block id from the header, coinbase hash, and tx hashes.
    pub fn block_id(
        &self,
        header: &BlockHeader,
        miner_tx_hash: &Hash32,
        tx_hashes: &[Hash32],
    ) -> Hash32 {
        block_id_from_parts(header, miner_tx_hash, tx_hashes)
    }

    /// Validate a header and its pricing record.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_header(
        &self,
        header: &BlockHeader,
        height: u64,
        parent: Option<ChainLink>,
        recent_timestamps: &[u64],
        pricing_history: &[PricingRecord],
        supply: Option<&CirculatingSupply>,
        previous_timestamp: Option<u64>,
        now: Option<u64>,
    ) -> Result<ValidatedHeader, ValidationError> {
        let hf_version = self.config.hf_version(height);
        if header.major_version != hf_version {
            return Err(ValidationError::VersionMismatch {
                height,
                expected: hf_version,
                actual: header.major_version,
            });
        }
        if let Some(parent) = parent {
            if header.prev_id != parent.hash {
                return Err(ValidationError::LinkMismatch(height));
            }
            if self.config.require_contiguous && parent.height + 1 != height {
                return Err(ValidationError::HeightGap {
                    height,
                    parent: parent.height,
                });
            }
        }
        if recent_timestamps.len() >= TIMESTAMP_CHECK_WINDOW {
            let median = median_timestamp(
                &recent_timestamps[recent_timestamps.len() - TIMESTAMP_CHECK_WINDOW..],
            );
            if header.timestamp < median {
                return Err(ValidationError::TimestampTooOld {
                    timestamp: header.timestamp,
                    median,
                });
            }
        }
        if let Some(now) = now {
            if header.timestamp > now.saturating_add(BLOCK_FUTURE_TIME_LIMIT) {
                return Err(ValidationError::TimestampTooNew {
                    timestamp: header.timestamp,
                    limit: BLOCK_FUTURE_TIME_LIMIT,
                });
            }
        }

        let expected_size = pricing_record_size(hf_version);
        if header.pricing_record.len() != expected_size {
            return Err(ValidationError::PricingRecord(format!(
                "expected {expected_size} bytes for hard fork {hf_version}, got {}",
                header.pricing_record.len()
            )));
        }
        let record = PricingRecord::from_bytes_exact(&header.pricing_record, hf_version)
            .map_err(|error| ValidationError::PricingRecord(error.to_string()))?;
        if record.is_empty() {
            if !self.config.allow_empty_pricing_record && hf_version >= HF_VERSION_DJED {
                return Err(ValidationError::PricingRecord(
                    "missing pricing record after the Djed hard fork".to_owned(),
                ));
            }
            return Ok(ValidatedHeader {
                hf_version,
                pricing_record: None,
            });
        }

        let previous_timestamp = previous_timestamp.unwrap_or(0);
        record
            .validate(hf_version, header.timestamp, previous_timestamp)
            .map_err(|error| ValidationError::PricingRecord(error.to_string()))?;
        if record.timestamp <= previous_timestamp
            || record.timestamp > header.timestamp.saturating_add(120)
        {
            return Err(ValidationError::PricingTimestamp {
                record: record.timestamp,
                block: header.timestamp,
            });
        }
        if self.config.verify_oracle_signature {
            record
                .verify_signature(&self.config.oracle_public_key, hf_version)
                .map_err(|error| ValidationError::OracleSignature(error.to_string()))?;
        }
        self.validate_derived_pricing(&record, hf_version, pricing_history, supply)?;
        Ok(ValidatedHeader {
            hf_version,
            pricing_record: Some(record),
        })
    }

    /// Validate the full block, including its transactions and reserve rules.
    pub fn validate_block(
        &self,
        block: &Block,
        context: &ValidationContext<'_>,
    ) -> Result<ValidatedBlock, ValidationError> {
        let height = context.height;
        let header = &block.header;
        let validated_header = self.validate_header(
            header,
            height,
            context.parent,
            context.recent_timestamps,
            context.pricing_history,
            context.supply,
            context.parent.map(|parent| parent.timestamp),
            context.now,
        )?;
        let hf_version = validated_header.hf_version;

        self.validate_miner_transaction(&block.miner_tx, height, hf_version)?;

        if hf_version == HF_VERSION_PAUSE && !block.tx_hashes.is_empty() {
            return Err(ValidationError::PausedFork);
        }

        let mut seen = HashSet::with_capacity(block.tx_hashes.len());
        let mut tallies = ConversionTallies::default();
        let mut delta = ReserveDelta::default();
        let mut outcomes = Vec::with_capacity(block.tx_hashes.len());
        for tx_hash in &block.tx_hashes {
            if !seen.insert(*tx_hash) {
                return Err(ValidationError::Transaction(
                    crate::storage::to_hex(tx_hash),
                    "duplicate transaction hash".to_owned(),
                ));
            }
            let tx = context.transactions.get(tx_hash).ok_or_else(|| {
                ValidationError::MissingTransaction(crate::storage::to_hex(tx_hash))
            })?;
            if tx.hash() != *tx_hash {
                return Err(ValidationError::TransactionHash(crate::storage::to_hex(
                    tx_hash,
                )));
            }
            if tx.is_coinbase() {
                return Err(ValidationError::Transaction(
                    crate::storage::to_hex(tx_hash),
                    "coinbase transaction in the non-coinbase list".to_owned(),
                ));
            }
            let outcome = self.validate_transaction(
                tx,
                tx_hash,
                height,
                hf_version,
                context.referenced_pricing,
                context.supply,
                context.pricing_history,
                &mut tallies,
                delta,
            )?;
            delta.add_conversion(
                match outcome.classification {
                    TxClassification::Conversion(tx_type) => tx_type,
                    _ => {
                        // Transfers contribute nothing to the supply.
                        outcomes.push(outcome);
                        continue;
                    }
                },
                tx.prefix.amount_burnt,
                tx.prefix.amount_minted,
            );
            outcomes.push(outcome);
        }

        let mut reserve_state = None;
        if let (Some(supply), Some(base_reward), Some(pricing_record)) = (
            context.supply,
            context.base_reward,
            validated_header.pricing_record.as_ref(),
        ) {
            let rewards = BlockRewards::split(base_reward, hf_version, pricing_record);
            delta.add_rewards(&rewards);
            reserve_state = Some(delta.apply(supply)?);
        }

        let difficulty = self.difficulty()?;
        let cumulative_difficulty = match context.parent {
            Some(parent) => parent
                .cumulative_difficulty
                .checked_add(u128::from(difficulty))
                .ok_or(ValidationError::DifficultyUnavailable)?,
            None => u128::from(difficulty),
        };

        let hashing_blob = block.hashing_blob();
        let pow_checked = self.verify_pow(&hashing_blob, difficulty, height)?;

        Ok(ValidatedBlock {
            id: block.id(),
            height,
            cumulative_difficulty,
            difficulty,
            pricing_record: validated_header.pricing_record,
            reserve_delta: delta,
            reserve_state,
            tx_outcomes: outcomes,
            pow_checked,
        })
    }

    /// Recompute the `get_reserve_info` payload from a reserve state.
    #[must_use]
    pub fn reserve_info(
        supply: &CirculatingSupply,
        pricing_record: &PricingRecord,
        history: &[PricingRecord],
        hf_version: u8,
    ) -> ReserveInfo {
        reserve_info(supply, pricing_record, history, hf_version)
    }

    fn difficulty(&self) -> Result<u64, ValidationError> {
        self.config
            .fixed_difficulty
            .ok_or(ValidationError::DifficultyUnavailable)
    }

    fn verify_pow(
        &self,
        hashing_blob: &[u8],
        difficulty: u64,
        height: u64,
    ) -> Result<bool, ValidationError> {
        #[cfg(feature = "pow-verify")]
        {
            let pow = self
                .pow
                .as_ref()
                .ok_or(ValidationError::PowBackendUnavailable)?;
            pow.verify(hashing_blob, difficulty, height)?;
            Ok(true)
        }
        #[cfg(not(feature = "pow-verify"))]
        {
            let _ = (hashing_blob, difficulty, height);
            Ok(false)
        }
    }

    fn validate_derived_pricing(
        &self,
        record: &PricingRecord,
        hf_version: u8,
        history: &[PricingRecord],
        supply: Option<&CirculatingSupply>,
    ) -> Result<(), ValidationError> {
        if hf_version >= HF_VERSION_V5 {
            if history.len() >= MOVING_AVERAGE_WINDOW {
                check_field(
                    "moving_average",
                    moving_average_price(history, record.spot),
                    record.moving_average,
                )?;
                check_field(
                    "stable_ma",
                    moving_average_stable_coin_price(history, record.stable),
                    record.stable_ma,
                )?;
                check_field(
                    "reserve_ma",
                    moving_average_reserve_coin_price(history, record.reserve),
                    record.reserve_ma,
                )?;
                check_field(
                    "reserve_ratio_ma",
                    moving_average_reserve_ratio(history, record.reserve_ratio),
                    record.reserve_ratio_ma,
                )?;
            }
            if let Some(supply) = supply {
                check_field(
                    "stable",
                    stable_coin_price(supply, record.spot),
                    record.stable,
                )?;
                check_field(
                    "reserve",
                    reserve_coin_price(supply, record.spot),
                    record.reserve,
                )?;
                check_field(
                    "reserve_ratio",
                    pr_reserve_ratio(supply, record.spot),
                    record.reserve_ratio,
                )?;
                if hf_version >= HF_VERSION_V6 {
                    check_field("yield_price", yield_coin_price(supply), record.yield_price)?;
                }
            }
        } else if hf_version >= HF_VERSION_PR_UPDATE {
            if let Some(supply) = supply {
                check_field(
                    "stable",
                    stable_coin_price(supply, record.spot),
                    record.stable,
                )?;
                check_field(
                    "stable_ma",
                    stable_coin_price(supply, record.moving_average),
                    record.stable_ma,
                )?;
                check_field(
                    "reserve",
                    reserve_coin_price(supply, record.spot),
                    record.reserve,
                )?;
                check_field(
                    "reserve_ma",
                    reserve_coin_price(supply, record.moving_average),
                    record.reserve_ma,
                )?;
                check_field(
                    "reserve_ratio",
                    pr_reserve_ratio(supply, record.spot),
                    record.reserve_ratio,
                )?;
            }
        } else if hf_version >= HF_VERSION_DJED {
            if let Some(supply) = supply {
                check_field(
                    "stable",
                    stable_coin_price(supply, record.spot),
                    record.stable,
                )?;
                check_field(
                    "stable_ma",
                    stable_coin_price(supply, record.moving_average),
                    record.stable_ma,
                )?;
                check_field(
                    "reserve",
                    reserve_coin_price(supply, record.spot),
                    record.reserve,
                )?;
                check_field(
                    "reserve_ma",
                    reserve_coin_price(supply, record.moving_average),
                    record.reserve_ma,
                )?;
            }
        }
        Ok(())
    }

    fn validate_miner_transaction(
        &self,
        tx: &Transaction,
        height: u64,
        _hf_version: u8,
    ) -> Result<(), ValidationError> {
        if tx.prefix.vin.len() != 1 {
            return Err(ValidationError::MinerTransaction(
                "coinbase transaction must have exactly one input",
            ));
        }
        let TxIn::Gen {
            height: miner_height,
        } = &tx.prefix.vin[0]
        else {
            return Err(ValidationError::MinerTransaction(
                "coinbase input is not txin_gen",
            ));
        };
        if *miner_height != height {
            return Err(ValidationError::MinerTransaction(
                "coinbase height does not match the block height",
            ));
        }
        if tx.prefix.version <= 1 {
            return Err(ValidationError::MinerTransaction(
                "coinbase transaction version must be greater than one",
            ));
        }
        if tx.rct_type() != Some(zephyr_primitives::types::rct_type::NULL) {
            return Err(ValidationError::MinerTransaction(
                "coinbase RingCT type must be null",
            ));
        }
        if tx.prefix.unlock_time != height + MINED_MONEY_UNLOCK_WINDOW {
            return Err(ValidationError::MinerTransaction(
                "coinbase unlock time does not match the mined money window",
            ));
        }
        for output in &tx.prefix.vout {
            if !matches!(output.target, TxOutTarget::TaggedKey { .. }) {
                return Err(ValidationError::MinerTransaction(
                    "coinbase outputs must be tagged key outputs",
                ));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_transaction(
        &self,
        tx: &Transaction,
        tx_hash: &Hash32,
        height: u64,
        hf_version: u8,
        referenced_pricing: &HashMap<u64, PricingRecord>,
        supply: Option<&CirculatingSupply>,
        history: &[PricingRecord],
        tallies: &mut ConversionTallies,
        running_delta: ReserveDelta,
    ) -> Result<TxOutcome, ValidationError> {
        let tx_hex = crate::storage::to_hex(tx_hash);
        check_typed_rct(tx)
            .map_err(|reason| ValidationError::Transaction(tx_hex.clone(), reason.to_owned()))?;
        let audit = classify_assets(tx)
            .map_err(|reason| ValidationError::Transaction(tx_hex.clone(), reason.to_owned()))?;
        let source = audit.source;
        let destination = audit.destination;
        let classification = if audit.source_tag == audit.destination_tag {
            TxClassification::Transfer(source)
        } else if source == destination {
            TxClassification::Audit(source)
        } else if let Some(tx_type) =
            TransactionType::from_assets(audit.source_tag.as_str(), audit.destination_tag.as_str())
        {
            TxClassification::Conversion(tx_type)
        } else {
            return Err(ValidationError::Transaction(
                tx_hex,
                "unsupported asset conversion".to_owned(),
            ));
        };

        let audit = matches!(classification, TxClassification::Audit(_));
        if (hf_version == HF_VERSION_AUDIT || hf_version == HF_VERSION_AUDIT_EXTENSION) && !audit {
            return Err(ValidationError::NonAuditTransaction(height));
        }
        if hf_version >= HF_VERSION_V11 && audit {
            return Err(ValidationError::AuditTransaction(height));
        }

        let mut delta = running_delta;
        let pricing_record_source = match classification {
            TxClassification::Conversion(tx_type) => {
                if !tx_pr_height_valid(height, tx.prefix.pricing_record_height) {
                    return Err(ValidationError::Transaction(
                        tx_hex.clone(),
                        format!(
                            "pricing record height {} is not within ten blocks of {}",
                            tx.prefix.pricing_record_height, height
                        ),
                    ));
                }
                let referenced = referenced_pricing.get(&tx.prefix.pricing_record_height);
                let mut source = PricingRecordSource::Unavailable;
                if let Some(reference) = referenced {
                    source = PricingRecordSource::Resolved;
                    let expected =
                        expected_minted(tx_type, tx.prefix.amount_burnt, reference, hf_version)
                            .ok_or_else(|| {
                                ValidationError::Transaction(
                                    tx_hex.clone(),
                                    "conversion pricing record has no usable rate".to_owned(),
                                )
                            })?;
                    if expected != tx.prefix.amount_minted {
                        return Err(ValidationError::MintedAmountMismatch {
                            tx: tx_hex.clone(),
                            expected,
                            actual: tx.prefix.amount_minted,
                        });
                    }
                } else if self.config.strict_pricing_references {
                    return Err(ValidationError::PricingRecordUnavailable {
                        tx: tx_hex.clone(),
                        height: tx.prefix.pricing_record_height,
                    });
                }

                tallies.add(tx_type, tx.prefix.amount_burnt, tx.prefix.amount_minted);
                if let (Some(supply), Some(reference)) = (supply, referenced) {
                    reserve_ratio_satisfied(
                        supply,
                        history,
                        reference,
                        tx_type,
                        tallies.zeph,
                        tallies.stables,
                        tallies.reserves,
                        hf_version,
                    )
                    .map_err(|error| ValidationError::ReserveRatio {
                        tx: tx_hex.clone(),
                        reason: error.to_string(),
                    })?;
                }
                delta.add_conversion(tx_type, tx.prefix.amount_burnt, tx.prefix.amount_minted);
                source
            }
            TxClassification::Transfer(_) | TxClassification::Audit(_) => {
                if !audit
                    && (tx.prefix.amount_burnt != 0
                        || tx.prefix.amount_minted != 0
                        || tx.prefix.pricing_record_height != 0)
                {
                    return Err(ValidationError::Transaction(
                        tx_hex.clone(),
                        "transfer carries conversion fields".to_owned(),
                    ));
                }
                PricingRecordSource::NotRequired
            }
        };

        Ok(TxOutcome {
            classification,
            source,
            destination,
            amount_burnt: tx.prefix.amount_burnt,
            amount_minted: tx.prefix.amount_minted,
            pricing_record: pricing_record_source,
            delta,
        })
    }
}

/// Running conversion tallies, mirroring the C++ per block accumulators.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConversionTallies {
    /// Net ZPH change.
    pub zeph: i128,
    /// Net ZSD change.
    pub stables: i128,
    /// Net ZRS change.
    pub reserves: i128,
}

impl ConversionTallies {
    fn add(&mut self, tx_type: TransactionType, burnt: u64, minted: u64) {
        let burnt = i128::from(burnt);
        let minted = i128::from(minted);
        match tx_type {
            TransactionType::MintStable => {
                self.zeph += burnt;
                self.stables += minted;
            }
            TransactionType::RedeemStable => {
                self.stables -= burnt;
                self.zeph -= minted;
            }
            TransactionType::MintReserve => {
                self.zeph += burnt;
                self.reserves += minted;
            }
            TransactionType::RedeemReserve => {
                self.reserves -= burnt;
                self.zeph -= minted;
            }
            TransactionType::MintYield | TransactionType::RedeemYield => {}
        }
    }
}

fn check_field(field: &'static str, expected: u64, actual: u64) -> Result<(), ValidationError> {
    if expected == actual {
        Ok(())
    } else {
        Err(ValidationError::PricingFieldMismatch {
            field,
            expected,
            actual,
        })
    }
}

fn expected_minted(
    tx_type: TransactionType,
    burnt: u64,
    pricing_record: &PricingRecord,
    hf_version: u8,
) -> Option<u64> {
    if pricing_record.has_missing_rates(hf_version) {
        return None;
    }
    Some(match tx_type {
        TransactionType::MintStable => zeph_to_zephusd(burnt, pricing_record, hf_version),
        TransactionType::RedeemStable => zephusd_to_zeph(burnt, pricing_record, hf_version),
        TransactionType::MintReserve => zeph_to_zephrsv(burnt, pricing_record, hf_version),
        TransactionType::RedeemReserve => zephrsv_to_zeph(burnt, pricing_record, hf_version),
        TransactionType::MintYield => zephusd_to_zyield(burnt, pricing_record),
        TransactionType::RedeemYield => zyield_to_zephusd(burnt, pricing_record),
    })
}

/// Require the Bulletproof+ RingCT sections to decode with their typed
/// layout, as C++ `serialize_rctsig_prunable` does while parsing.
///
/// `Transaction::from_bytes` keeps the prunable section opaque, so without
/// this check a truncated or padded prunable section from a peer would be
/// committed even though the reference node cannot deserialize it. Legacy
/// RingCT types keep their verbatim prunable bytes.
fn check_typed_rct(tx: &Transaction) -> Result<(), &'static str> {
    if tx.rct_type() == Some(zephyr_primitives::types::rct_type::BULLETPROOF_PLUS) {
        tx.rct()
            .map_err(|_| "malformed Bulletproof+ RingCT sections")?;
    }
    Ok(())
}

/// Asset tags and their typed form for one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AssetAudit {
    source: Asset,
    destination: Asset,
    source_tag: String,
    destination_tag: String,
}

/// Classify a transaction by its raw input and output asset tags.
///
/// The raw tags are retained because the audit hard forks distinguish the
/// legacy spelling (`ZEPH`) from the current spelling (`ZPH`) even though both
/// decode to the same [`Asset`].
fn classify_assets(tx: &Transaction) -> Result<AssetAudit, &'static str> {
    // Every tag is kept together with its parsed asset, so no later step has
    // to re-parse and nothing below can panic on untrusted input.
    let mut sources: BTreeMap<String, Asset> = BTreeMap::new();
    for input in &tx.prefix.vin {
        match input {
            TxIn::Gen { .. } => return Err("txin_gen is only allowed in the coinbase"),
            TxIn::Key { asset_type, .. } => {
                let text = std::str::from_utf8(asset_type).map_err(|_| "invalid asset utf-8")?;
                let asset = Asset::parse_any(text).ok_or("unknown source asset")?;
                sources.insert(text.to_owned(), asset);
            }
            TxIn::ToScript { .. } | TxIn::ToScriptHash { .. } => {
                return Err("script inputs are not supported");
            }
        }
    }
    if sources.len() != 1 {
        return Err("transaction must have exactly one source asset");
    }
    let (source_tag, source) = sources
        .pop_first()
        .ok_or("transaction must have exactly one source asset")?;

    let mut destinations: BTreeMap<String, Asset> = BTreeMap::new();
    for output in &tx.prefix.vout {
        match &output.target {
            TxOutTarget::TaggedKey { asset_type, .. } => {
                let text = std::str::from_utf8(asset_type).map_err(|_| "invalid asset utf-8")?;
                let asset = Asset::parse_any(text).ok_or("unknown destination asset")?;
                destinations.insert(text.to_owned(), asset);
            }
            TxOutTarget::ToScript(_) | TxOutTarget::ToScriptHash(_) => {
                return Err("script outputs are not supported");
            }
        }
    }
    let (destination_tag, destination) = match destinations.len() {
        0 => return Err("transaction has no destination asset"),
        1 => {
            let only = destinations
                .pop_first()
                .ok_or("transaction has no destination asset")?;
            if only.1 != source {
                // A single destination that differs from the source is a
                // conversion without change, which the reference rejects.
                return Err("conversion without change is not allowed");
            }
            only
        }
        2 => {
            if !destinations.values().any(|asset| *asset == source) {
                return Err("conversion outputs must include the source asset");
            }
            destinations
                .into_iter()
                .find(|(_, asset)| *asset != source)
                .ok_or("conversion outputs must include a destination asset")?
        }
        _ => return Err("transaction has too many destination assets"),
    };
    Ok(AssetAudit {
        source,
        destination,
        source_tag,
        destination_tag,
    })
}

/// Median timestamp using the same even-size rule as the C++ helper.
#[must_use]
pub fn median_timestamp(timestamps: &[u64]) -> u64 {
    if timestamps.is_empty() {
        return 0;
    }
    let mut sorted = timestamps.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[n]
    } else {
        let sum = u128::from(sorted[n - 1]) + u128::from(sorted[n]);
        (sum / 2) as u64
    }
}

/// Compute a block id from the header parts, matching `get_block_hashing_blob`.
#[must_use]
pub fn block_id_from_parts(
    header: &BlockHeader,
    miner_tx_hash: &Hash32,
    tx_hashes: &[Hash32],
) -> Hash32 {
    let mut hashes = Vec::with_capacity(1 + tx_hashes.len());
    hashes.push(*miner_tx_hash);
    hashes.extend_from_slice(tx_hashes);
    let root = tree_hash(&hashes);
    let mut writer = Writer::new();
    header.write(&mut writer);
    writer.write_bytes(&root);
    writer.write_varint((tx_hashes.len() + 1) as u64);
    let blob = writer.into_bytes();
    let mut writer = Writer::new();
    writer.write_varint(blob.len() as u64);
    writer.write_bytes(&blob);
    cn_fast_hash(writer.as_slice())
}

/// Helper for tests and replay: build the reserve snapshot for a block.
#[must_use]
pub fn build_reserve_snapshot(
    height: u64,
    supply: &CirculatingSupply,
    already_generated_coins: u64,
    pricing_record_height: u64,
) -> ReserveSnapshot {
    ReserveSnapshot {
        height,
        supply: *supply,
        already_generated_coins,
        pricing_record_height,
    }
}

/// Fee conversion helper exposed for transaction builders and tests.
#[must_use]
pub fn fee_in_zeph(
    asset: Asset,
    amount: u64,
    pricing_record: &PricingRecord,
    hf_version: u8,
) -> u64 {
    fee_in_zeph_equivalent(asset.ticker(), amount, pricing_record, hf_version)
}

/// Reverse fee conversion helper exposed for transaction builders and tests.
#[must_use]
pub fn fee_in_asset(
    asset: Asset,
    amount: u64,
    pricing_record: &PricingRecord,
    hf_version: u8,
) -> u64 {
    fee_in_asset_equivalent(asset.ticker(), amount, pricing_record, hf_version)
}

/// Moving average reserve ratio helper used by reserve snapshots.
#[must_use]
pub fn ma_ratio(supply: &CirculatingSupply, pricing_record: &PricingRecord) -> f64 {
    ma_reserve_ratio(supply, pricing_record)
}

/// Empty hash constant re-exported for replay tooling.
pub const EMPTY_HASH: Hash32 = NULL_HASH;

#[cfg(test)]
mod tests {
    use super::*;
    use zephyr_primitives::{TransactionPrefix, TxOut};

    fn tx(inputs: &[&str], outputs: &[&str]) -> Transaction {
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: 0,
                vin: inputs
                    .iter()
                    .map(|asset| TxIn::Key {
                        amount: 0,
                        asset_type: asset.as_bytes().to_vec(),
                        key_offsets: vec![1],
                        k_image: [7_u8; 32],
                    })
                    .collect(),
                vout: outputs
                    .iter()
                    .map(|asset| TxOut {
                        amount: 0,
                        target: TxOutTarget::TaggedKey {
                            key: [9_u8; 32],
                            asset_type: asset.as_bytes().to_vec(),
                            view_tag: 0,
                        },
                    })
                    .collect(),
                extra: Vec::new(),
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: vec![rct_type_bpp()],
            rct_prunable: Vec::new(),
        }
    }

    fn rct_type_bpp() -> u8 {
        zephyr_primitives::types::rct_type::BULLETPROOF_PLUS
    }

    /// 05c item 6: `classify_assets` used `expect` on paths 05c believed
    /// unreachable. Two destination tags that both alias the source asset
    /// (legacy `ZEPH` and current `ZPH`) reached the
    /// "two destinations include the source" `expect` and panicked. Every
    /// malformed shape must now be an ordinary rejection.
    #[test]
    fn classify_assets_never_panics_on_alias_tags() {
        assert_eq!(
            classify_assets(&tx(&["ZPH"], &["ZEPH", "ZPH"])),
            Err("conversion outputs must include a destination asset")
        );
        assert!(classify_assets(&tx(&["ZPH", "ZEPH"], &["ZPH"])).is_err());
        assert!(classify_assets(&tx(&[], &["ZPH"])).is_err());
        assert!(classify_assets(&tx(&["ZPH"], &[])).is_err());
        assert!(classify_assets(&tx(&["ZPH"], &["ZSD"])).is_err());
        assert!(classify_assets(&tx(&["ZPH"], &["ZSD", "ZRS"])).is_err());
        assert!(classify_assets(&tx(&["ZPH"], &["ZPH", "ZSD", "ZRS"])).is_err());
        assert!(classify_assets(&tx(&["\u{ff}"], &["ZPH"])).is_err());
        assert!(classify_assets(&tx(&["NOPE"], &["ZPH"])).is_err());
    }

    /// A Bulletproof+ transaction whose prunable section does not decode
    /// is rejected before it can be committed.
    #[test]
    fn malformed_bulletproof_plus_prunable_is_rejected() {
        let mut malformed = tx(&["ZPH"], &["ZPH"]);
        malformed.rct_prunable = vec![1, 2, 3];
        assert_eq!(
            check_typed_rct(&malformed),
            Err("malformed Bulletproof+ RingCT sections")
        );
        let mut legacy = malformed.clone();
        legacy.rct_base = vec![zephyr_primitives::types::rct_type::CLSAG];
        assert_eq!(check_typed_rct(&legacy), Ok(()));
    }

    #[test]
    fn classify_assets_accepts_the_valid_shapes() {
        let transfer = classify_assets(&tx(&["ZPH"], &["ZPH"])).unwrap();
        assert_eq!(
            (transfer.source, transfer.destination),
            (Asset::Zph, Asset::Zph)
        );
        let mint = classify_assets(&tx(&["ZPH"], &["ZSD", "ZPH"])).unwrap();
        assert_eq!((mint.source, mint.destination), (Asset::Zph, Asset::Zsd));
        assert_eq!(mint.destination_tag, "ZSD");
        let audit = classify_assets(&tx(&["ZEPH"], &["ZPH"]));
        // A legacy source with the current spelling is the audit shape.
        let audit = audit.unwrap();
        assert_eq!(audit.source_tag, "ZEPH");
        assert_eq!(audit.destination_tag, "ZPH");
    }
}
