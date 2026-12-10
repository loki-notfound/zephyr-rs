//! Deterministic Zephyr block, transaction, oracle, and Djed validation.
//!
//! The validator mirrors the consensus relevant half of
//! `Blockchain::handle_block_to_main_chain` in
//! `../reference/zephyr/src/cryptonote_core/blockchain.cpp`:
//!
//! - header hard fork version and previous block linkage,
//! - median timestamp bounds and the two hour future limit,
//! - pricing record structure, RSA-512 signature, and derived moving averages,
//! - coinbase prevalidation and the full `validate_miner_transaction`
//!   reward rules: output count and asset layout per hard fork, the
//!   governance outputs and the HF11 unauditable payout, per asset fee
//!   outputs, and the base reward minus reserve and yield plus fees,
//!   computed in wrapping `uint64_t` arithmetic exactly like C++
//!   (`ZEPH-CSB-005`),
//! - transaction asset classification, conversion pricing record references,
//!   converted amount parity, and the Djed reserve ratio rules,
//! - the transaction rules of `check_tx_semantic`, `check_tx_outputs`, and
//!   `check_tx_inputs`: version bounds, output asset gating, Bulletproof+
//!   only RingCT, ring size sixteen, sorted and torsion free key images,
//!   intra transaction, intra block, and cross block double spends,
//!   duplicate transaction hashes, ring member resolution with unlock and
//!   spendable age checks, `verRctSemanticsSimple2`, and CLSAG verification.
//!
//! The chain ledger (output index, spent key images, stored transactions) is
//! reached through the [`LedgerView`] trait, implemented by `NodeStore`.
//! [`ValidatorConfig::for_network`] is the production policy and fails closed:
//! it requires a complete ledger, a tracked reserve supply, contiguous
//! heights, and resolvable pricing record references.
//! [`ValidatorConfig::replay`] exists only for golden fixtures that cover a
//! partial window of a chain and is never used by P2P sync.
//!
//! RandomX proof of work is intentionally isolated behind the optional
//! `pow-verify` Cargo feature. With the feature off, which is the default used
//! for golden replay and regtest fixed difficulty, `validate_block` reports
//! `pow_checked = false` and never pretends that proof of work was verified.
//! With the feature on a [`PowVerifier`] backend must be installed with
//! [`BlockValidator::with_pow`]. The `randomx` feature implies `pow-verify`
//! and provides the backend: `zephyr_pow::RandomXPowVerifier` from the
//! isolated `crates/zephyr-pow` crate, the only crate that links C++ (see
//! [`crate::pow`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use thiserror::Error;
use zephyr_crypto::ringct::{verify_clsags, verify_semantics_for_fork};
use zephyr_crypto::{derive_public_key, key_derivation, Address, PublicKey, SecretKey};
use zephyr_djed::{
    conversion_rate, fee_in_asset_equivalent, fee_in_zeph_equivalent, ma_reserve_ratio,
    moving_average_price, moving_average_reserve_coin_price, moving_average_reserve_ratio,
    moving_average_stable_coin_price, pr_reserve_ratio, reserve_coin_price, reserve_info,
    reserve_ratio_satisfied, stable_coin_price, tx_pr_height_valid, yield_coin_price,
    zeph_to_zephrsv, zeph_to_zephusd, zeph_yield_reward, zephrsv_to_zeph, zephusd_to_zeph,
    zephusd_to_zyield, zyield_to_zephusd, CirculatingSupply, ReserveInfo, TransactionType, COIN,
    MOVING_AVERAGE_WINDOW,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::{
    fork_version_for_height, HF_VERSION_AUDIT, HF_VERSION_AUDIT_EXTENSION, HF_VERSION_DJED,
    HF_VERSION_PAUSE, HF_VERSION_PR_UPDATE, HF_VERSION_V11, HF_VERSION_V11_FORK_HEIGHT,
    HF_VERSION_V5, HF_VERSION_V6, HF_VERSION_V7,
};
use zephyr_primitives::{
    cn_fast_hash, pricing_record_size, tree_hash, Asset, Block, BlockHeader, Network, Transaction,
    TxIn, TxOutTarget, Writer, CURRENT_TRANSACTION_VERSION, NULL_HASH,
};

use crate::checkpoints::Checkpoints;
use crate::storage::{Hash32, OutputEntry, ReserveSnapshot};

/// Number of recent timestamps used by the median timestamp rule.
pub const TIMESTAMP_CHECK_WINDOW: usize = 60;
/// Maximum number of seconds a block timestamp may lead local time.
pub const BLOCK_FUTURE_TIME_LIMIT: u64 = 2 * 60 * 60;
/// Unlock window applied to every coinbase output.
pub const MINED_MONEY_UNLOCK_WINDOW: u64 = 60;
/// Minimum borrow threshold for the yield reward, twice `COIN`.
const YIELD_REWARD_RESERVE_RATIO_MIN: u64 = 2 * COIN;
/// Ring size enforced by `check_tx_inputs`: `min_mixin = 15` plus the real
/// output, with no larger rings allowed.
pub const RING_SIZE: usize = 16;
/// `CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE`: blocks before an output may be a
/// ring member.
pub const TX_SPENDABLE_AGE: u64 = 10;
/// `CRYPTONOTE_MAX_BLOCK_NUMBER`: unlock times below are heights, above are
/// timestamps.
pub const MAX_BLOCK_NUMBER: u64 = 500_000_000;
/// `CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS`.
const LOCKED_TX_ALLOWED_DELTA_BLOCKS: u64 = 1;
/// `CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V2`.
const LOCKED_TX_ALLOWED_DELTA_SECONDS: u64 = 120 * LOCKED_TX_ALLOWED_DELTA_BLOCKS;
/// `DIFFICULTY_TARGET_V2`, used by `get_adjusted_time`.
const TARGET_SECONDS: u64 = 120;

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
    /// The coinbase reward outputs break `validate_miner_transaction`.
    #[error("invalid miner transaction reward: {0}")]
    MinerReward(String),
    /// Coinbase amounts must be checked but the base reward is unknown.
    #[error("coinbase amounts cannot be checked at height {0}: the base reward is unknown")]
    BaseRewardUnavailable(u64),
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
    /// The block's minor version votes for an older hard fork.
    #[error("block vote {vote} is below hard fork version {version}")]
    VoteTooLow {
        /// Voting version, `minor_version` or one for zero.
        vote: u8,
        /// Hard fork version in force.
        version: u8,
    },
    /// A key image is spent twice, inside one transaction, inside one block,
    /// or against the chain.
    #[error("double spend of key image {0}")]
    DoubleSpend(String),
    /// A transaction hash is already stored on the chain.
    #[error("transaction {0} is already in the blockchain")]
    DuplicateTransaction(String),
    /// The ledger backend failed.
    #[error("ledger error: {0}")]
    Ledger(String),
    /// Ring members cannot be resolved because the output index is not
    /// complete from genesis, and the policy requires them.
    #[error("ring members cannot be resolved: the output index is not complete from genesis")]
    LedgerIncomplete,
    /// The reserve supply is unknown, and the policy requires it to check
    /// the supply derived pricing record fields.
    #[error("reserve supply is unknown at height {0}; derived pricing fields cannot be checked")]
    SupplyUnavailable(u64),
    /// A block at a checkpoint height does not carry the checkpoint id
    /// (`CHECKPOINT VALIDATION FAILED`).
    #[error("checkpoint validation failed: {0}")]
    CheckpointMismatch(String),
}

/// Read only view of the committed chain ledger.
///
/// `NodeStore` implements this trait. Replay fixtures may pass `None`
/// instead, which is only accepted when [`ValidatorConfig::require_ledger`]
/// is false.
pub trait LedgerView {
    /// Whether `key_image` is spent by a committed block.
    fn key_image_spent(&self, key_image: &Hash32) -> Result<bool, ValidationError>;
    /// Whether a non-coinbase transaction with this hash is committed.
    fn transaction_exists(&self, hash: &Hash32) -> Result<bool, ValidationError>;
    /// The RingCT output at a global index.
    fn output(&self, index: u64) -> Result<Option<OutputEntry>, ValidationError>;
    /// Whether the output index is complete from genesis.
    fn complete(&self) -> Result<bool, ValidationError>;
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
#[derive(Clone, Copy)]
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
    /// Committed chain ledger, when available.
    pub ledger: Option<&'a dyn LedgerView>,
}

impl core::fmt::Debug for ValidationContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ValidationContext")
            .field("height", &self.height)
            .field("parent", &self.parent)
            .field("recent_timestamps", &self.recent_timestamps.len())
            .field("pricing_history", &self.pricing_history.len())
            .field("referenced_pricing", &self.referenced_pricing.len())
            .field("supply", &self.supply)
            .field("transactions", &self.transactions.len())
            .field("base_reward", &self.base_reward)
            .field("block_weight", &self.block_weight)
            .field("now", &self.now)
            .field("ledger", &self.ledger.is_some())
            .finish()
    }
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
    /// Whether a block may carry an empty pricing record from the Djed hard
    /// fork onward. `pricing_record::valid` accepts an empty record at every
    /// hard fork (an oracle outage), so both constructors set this; it only
    /// exists so a test can model a stricter policy.
    pub allow_empty_pricing_record: bool,
    /// Whether the supply derived pricing record fields must be checked.
    /// When true a block with a non-empty pricing record is rejected if the
    /// reserve supply is unknown, instead of silently skipping the checks.
    pub require_supply: bool,
    /// Whether every non-coinbase transaction must be checked against a
    /// complete ledger: cross block double spends, duplicate hashes, ring
    /// member resolution, input maturity, and CLSAG verification.
    pub require_ledger: bool,
    /// Whether `pricing_history` is the complete C++ history. When true the
    /// moving average fields are always recomputed, which forces them to
    /// zero below 719 records exactly like `get_moving_average_*`. Partial
    /// window fixtures set it to false and check moving averages only once
    /// a full window is available.
    pub history_complete: bool,
    /// Whether the coinbase reward amounts are checked with the full
    /// `validate_miner_transaction` rules. The block base reward
    /// ([`ValidationContext::base_reward`], the `get_block_reward` result)
    /// must then be known, or the block is rejected. Partial window replay
    /// fixtures only know the summed coinbase output from the golden header,
    /// which is not the base reward, so they turn this off.
    pub require_coinbase_amounts: bool,
    /// Whether this block comes from a trusted local bootstrap import
    /// (`zephyrd-rs import-raw --trusted-import`). When true the proof of
    /// work and the RingCT cryptography (`verRctSemanticsSimple` and CLSAG)
    /// are skipped, like the C++ `blockchain_import` fast path. Every other
    /// rule (linkage, coinbase, pricing records, reserve, ring member
    /// resolution, key images) still applies. Both constructors set it to
    /// false, and P2P sync never sets it.
    pub trusted_import: bool,
    /// Consensus checkpoints: a block at a pinned height must carry the
    /// pinned id. [`Self::for_network`] loads the hardcoded table of the
    /// network; [`Self::replay`] pins nothing.
    pub checkpoints: Checkpoints,
}

impl ValidatorConfig {
    /// Replay configuration for golden fixtures that cover only part of a
    /// chain.
    ///
    /// The fixture has no ledger before its first block, no reserve supply,
    /// and pricing record references outside the captured window, so this
    /// policy skips exactly those checks. It is never used for P2P sync.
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
            allow_empty_pricing_record: true,
            require_supply: false,
            require_ledger: false,
            history_complete: false,
            require_coinbase_amounts: false,
            trusted_import: false,
            checkpoints: Checkpoints::none(),
        }
    }

    /// Production policy for a network, using its static oracle key.
    ///
    /// Every check is on (`ZEPH-RS-03` / `ZR-03`): contiguous heights,
    /// resolvable pricing record references, a tracked reserve supply, a
    /// complete ledger, the full pricing history, and the full coinbase
    /// reward rules. The difficulty is not
    /// fixed; the caller supplies the retarget result per block.
    #[must_use]
    pub fn for_network(network: Network) -> Self {
        Self {
            network,
            hf_override: None,
            oracle_public_key: network.config().oracle_public_key.to_owned(),
            verify_oracle_signature: true,
            fixed_difficulty: None,
            require_contiguous: true,
            strict_pricing_references: true,
            allow_empty_pricing_record: true,
            require_supply: true,
            require_ledger: true,
            history_complete: true,
            require_coinbase_amounts: true,
            trusted_import: false,
            checkpoints: Checkpoints::for_network(network),
        }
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
    /// Verify the proof of work for a block of the stored chain at `height`.
    /// The backend resolves its own seed, if it needs one.
    fn verify(
        &self,
        hashing_blob: &[u8],
        difficulty: u64,
        height: u64,
    ) -> Result<(), ValidationError>;

    /// The height whose block id keys the hash at `height`, for backends
    /// that need a seed (`rx_seedheight` for RandomX). `None` means the
    /// backend needs no seed. A caller that verifies blocks of an
    /// alternative chain resolves the seed on that chain and calls
    /// [`Self::verify_with_seed`].
    fn seed_height(&self, height: u64) -> Option<u64> {
        let _ = height;
        None
    }

    /// Verify the proof of work with an explicit seed block id, the way
    /// `get_altblock_longhash` keys RandomX for an alternative block. The
    /// default ignores the seed and calls [`Self::verify`].
    fn verify_with_seed(
        &self,
        hashing_blob: &[u8],
        difficulty: u64,
        height: u64,
        seed_hash: &Hash32,
    ) -> Result<(), ValidationError> {
        let _ = seed_hash;
        self.verify(hashing_blob, difficulty, height)
    }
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

/// A shareable proof of work backend.
pub type SharedPowVerifier = std::sync::Arc<dyn PowVerifier + Send + Sync>;

/// The consensus validator.
pub struct BlockValidator {
    config: ValidatorConfig,
    pow: Option<SharedPowVerifier>,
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
    pub fn with_pow(self, pow: Box<dyn PowVerifier + Send + Sync>) -> Self {
        self.with_shared_pow(SharedPowVerifier::from(pow))
    }

    /// Install a shared proof of work backend, as `LevinClient::with_pow`
    /// does for every synced block.
    #[must_use]
    pub fn with_shared_pow(mut self, pow: SharedPowVerifier) -> Self {
        self.pow = Some(pow);
        self
    }

    /// Whether this build verifies proof of work for the blocks it accepts:
    /// the `pow-verify` feature is on and a backend is installed.
    #[must_use]
    pub fn verifies_pow(&self) -> bool {
        cfg!(feature = "pow-verify") && self.pow.is_some() && !self.config.trusted_import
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
        // `HardFork::do_check`: the vote (`minor_version`, with zero read as
        // one) must be at least the version in force.
        let vote = block_vote(header);
        if vote < hf_version {
            return Err(ValidationError::VoteTooLow {
                vote,
                version: hf_version,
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
        self.validate_derived_pricing(&record, height, hf_version, pricing_history, supply)?;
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
        // `checkpoints::check_block`: a block at a checkpoint height must
        // carry the pinned id. Checked first so a forged block at a pinned
        // height costs no transaction or proof of work verification.
        let id = block.id();
        if let Some(reason) = self.config.checkpoints.mismatch(height, &id) {
            return Err(ValidationError::CheckpointMismatch(reason));
        }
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

        let ledger = context.ledger;
        let ledger_complete = match ledger {
            Some(ledger) => ledger.complete()?,
            None => false,
        };
        if self.config.require_ledger && !block.tx_hashes.is_empty() && !ledger_complete {
            return Err(ValidationError::LedgerIncomplete);
        }

        let mut seen = HashSet::with_capacity(block.tx_hashes.len());
        let mut block_key_images = HashSet::new();
        let mut tallies = ConversionTallies::default();
        let mut delta = ReserveDelta::default();
        let mut outcomes = Vec::with_capacity(block.tx_hashes.len());
        let mut fee_map = FeeMap::new();
        for tx_hash in &block.tx_hashes {
            if !seen.insert(*tx_hash) {
                return Err(ValidationError::Transaction(
                    crate::storage::to_hex(tx_hash),
                    "duplicate transaction hash".to_owned(),
                ));
            }
            // `m_db->tx_exists(tx_id)`: a transaction already in the chain
            // can never be added again (ZR-02).
            if let Some(ledger) = ledger {
                if ledger.transaction_exists(tx_hash)? {
                    return Err(ValidationError::DuplicateTransaction(
                        crate::storage::to_hex(tx_hash),
                    ));
                }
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
                &TxContext {
                    height,
                    hf_version,
                    referenced_pricing: context.referenced_pricing,
                    block_pricing: validated_header.pricing_record.as_ref(),
                    supply: context.supply,
                    history: context.pricing_history,
                    recent_timestamps: context.recent_timestamps,
                    now: context.now,
                    ledger: if ledger_complete { ledger } else { None },
                    spent: ledger,
                },
                &mut block_key_images,
                &mut tallies,
                delta,
            )?;
            if let TxClassification::Conversion(tx_type) = outcome.classification {
                delta.add_conversion(tx_type, tx.prefix.amount_burnt, tx.prefix.amount_minted);
            }
            // `fee_map[fee_asset_type] += fee`, keyed by the source asset and
            // renamed from the audit fork on, in wrapping `uint64_t`.
            let fee = transaction_fee(tx).map_err(|reason| {
                ValidationError::Transaction(crate::storage::to_hex(tx_hash), reason.to_owned())
            })?;
            add_fee(&mut fee_map, outcome.source, hf_version, fee);
            outcomes.push(outcome);
        }

        if self.config.require_coinbase_amounts {
            let base_reward = context
                .base_reward
                .ok_or(ValidationError::BaseRewardUnavailable(height))?;
            validate_miner_reward(
                &block.miner_tx,
                height,
                hf_version,
                base_reward,
                &fee_map,
                self.config.network,
            )?;
        }

        // `handle_block_to_main_chain` splits the base reward whether or not
        // the block carries a pricing record: an empty record (oracle
        // outage) only suppresses the ZSD yield reward through
        // `has_missing_rates`, the reserve reward is still added
        // (ZEPH-RS-11).
        let mut reserve_state = None;
        if let (Some(supply), Some(base_reward)) = (context.supply, context.base_reward) {
            let empty = PricingRecord::default();
            let pricing_record = validated_header.pricing_record.as_ref().unwrap_or(&empty);
            let rewards = BlockRewards::split(base_reward, hf_version, pricing_record);
            delta.add_rewards(&rewards);
            let mut state = delta.apply(supply)?;
            // `BlockchainLMDB::add_block` pins the legacy reserve tally at
            // height 274662 instead of adding the reserve reward.
            if height == SUPPLY_PATCH_HEIGHT && hf_version <= HF_VERSION_AUDIT {
                state.zeph = SUPPLY_PATCH_TALLY_ZEPH;
            }
            reserve_state = Some(state);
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
            id,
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
        if self.config.trusted_import {
            return Ok(false);
        }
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

    /// The pricing record value checks of `handle_block_to_main_chain`.
    ///
    /// Moving averages are recomputed whenever the history is complete, so
    /// with fewer than 719 records they must be zero, exactly like
    /// `get_moving_average_*` (`ZEPH-RS-03`). The supply derived fields are
    /// checked whenever the supply is known; with [`ValidatorConfig::
    /// require_supply`] an unknown supply rejects the block instead of
    /// skipping the checks. The HF3 and HF4 branches also require the
    /// fields the C++ code pins to zero.
    fn validate_derived_pricing(
        &self,
        record: &PricingRecord,
        height: u64,
        hf_version: u8,
        history: &[PricingRecord],
        supply: Option<&CirculatingSupply>,
    ) -> Result<(), ValidationError> {
        if hf_version < HF_VERSION_DJED {
            return Ok(());
        }
        if supply.is_none() && self.config.require_supply {
            return Err(ValidationError::SupplyUnavailable(height));
        }
        // `blockchain_height == 274662` override of the reserve tally used
        // for the HF3 price checks, applied to the supply view only.
        let patched;
        let supply = match supply {
            Some(supply) if hf_version < HF_VERSION_PR_UPDATE && height == SUPPLY_PATCH_HEIGHT => {
                patched = CirculatingSupply {
                    zeph: SUPPLY_PATCH_PRICING_ZEPH,
                    ..*supply
                };
                Some(&patched)
            }
            other => other,
        };
        if hf_version >= HF_VERSION_V5 {
            if self.config.history_complete || history.len() >= MOVING_AVERAGE_WINDOW {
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
            check_field("reserve_ratio_ma", 0, record.reserve_ratio_ma)?;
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
        } else {
            check_field("reserve_ratio", 0, record.reserve_ratio)?;
            check_field("reserve_ratio_ma", 0, record.reserve_ratio_ma)?;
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
        // `check_outs_overflow`: the plain sum of every output amount must
        // fit in `uint64_t`, so no per asset sum below can wrap.
        let mut money = 0_u64;
        for output in &tx.prefix.vout {
            money = money
                .checked_add(output.amount)
                .ok_or(ValidationError::MinerTransaction(
                    "coinbase output amounts overflow",
                ))?;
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

    /// Validate one non-coinbase transaction.
    ///
    /// The checks follow the C++ order closely enough that the accepted set
    /// is identical: `check_tx_semantic` and `check_tx_outputs` shape rules,
    /// `check_tx_inputs` version, ring size, key image, ring member, and
    /// maturity rules, the conversion rules of `handle_block_to_main_chain`
    /// and `tx_memory_pool::add_tx`, then `verRctSemanticsSimple2` and the
    /// CLSAG ring signatures.
    fn validate_transaction(
        &self,
        tx: &Transaction,
        tx_hash: &Hash32,
        ctx: &TxContext<'_>,
        block_key_images: &mut HashSet<Hash32>,
        tallies: &mut ConversionTallies,
        running_delta: ReserveDelta,
    ) -> Result<TxOutcome, ValidationError> {
        let tx_hex = crate::storage::to_hex(tx_hash);
        let invalid = |reason: String| ValidationError::Transaction(tx_hex.clone(), reason);
        let height = ctx.height;
        let hf_version = ctx.hf_version;

        check_transaction_shape(tx, hf_version).map_err(invalid)?;
        check_typed_rct(tx).map_err(|reason| invalid(reason.to_owned()))?;

        // Key images: intra block and cross block double spends.
        for input in &tx.prefix.vin {
            if let TxIn::Key { k_image, .. } = input {
                if !block_key_images.insert(*k_image) {
                    return Err(ValidationError::DoubleSpend(crate::storage::to_hex(
                        k_image,
                    )));
                }
                if let Some(spent) = ctx.spent {
                    if spent.key_image_spent(k_image)? {
                        return Err(ValidationError::DoubleSpend(crate::storage::to_hex(
                            k_image,
                        )));
                    }
                }
            }
        }

        let classification =
            classify_transaction(tx).map_err(|reason| invalid(reason.to_owned()))?;
        let (source, destination) = classification.assets();

        let audit = matches!(classification, TxClassification::Audit(_));
        if (hf_version == HF_VERSION_AUDIT || hf_version == HF_VERSION_AUDIT_EXTENSION) && !audit {
            return Err(ValidationError::NonAuditTransaction(height));
        }
        if hf_version >= HF_VERSION_V11 && audit {
            return Err(ValidationError::AuditTransaction(height));
        }

        let mut delta = running_delta;
        let mut rate = None;
        let pricing_record_source = match classification {
            TxClassification::Conversion(tx_type) => {
                if hf_version < HF_VERSION_DJED {
                    return Err(invalid(
                        "conversions are only allowed from the Djed hard fork".to_owned(),
                    ));
                }
                // `tx_memory_pool::add_tx`: "0 burnt/minted for a conversion
                // tx" (ZEPH-RS-03).
                if tx.prefix.amount_burnt == 0 || tx.prefix.amount_minted == 0 {
                    return Err(invalid(
                        "conversion with a zero burnt or minted amount".to_owned(),
                    ));
                }
                check_conversion_outputs(tx, &classification).map_err(invalid)?;
                // `have_valid_pr` and `reserve_ratio_satisfied` use the
                // block's own pricing record; an empty record or one with
                // missing rates rejects every conversion in the block.
                let block_pricing = ctx
                    .block_pricing
                    .filter(|record| !record.has_missing_rates(hf_version))
                    .ok_or_else(|| {
                        invalid("conversion in a block without a usable pricing record".to_owned())
                    })?;
                if !tx_pr_height_valid(height, tx.prefix.pricing_record_height) {
                    return Err(invalid(format!(
                        "pricing record height {} is not within ten blocks of {}",
                        tx.prefix.pricing_record_height, height
                    )));
                }
                let referenced = ctx.referenced_pricing.get(&tx.prefix.pricing_record_height);
                let mut source = PricingRecordSource::Unavailable;
                if let Some(reference) = referenced {
                    source = PricingRecordSource::Resolved;
                    let expected =
                        expected_minted(tx_type, tx.prefix.amount_burnt, reference, hf_version)
                            .ok_or_else(|| {
                                invalid("conversion pricing record has no usable rate".to_owned())
                            })?;
                    if expected != tx.prefix.amount_minted {
                        return Err(ValidationError::MintedAmountMismatch {
                            tx: tx_hex.clone(),
                            expected,
                            actual: tx.prefix.amount_minted,
                        });
                    }
                    rate = Some(conversion_rate(tx_type, reference, hf_version).ok_or_else(
                        || invalid("conversion pricing record has no usable rate".to_owned()),
                    )?);
                } else if self.config.strict_pricing_references {
                    return Err(ValidationError::PricingRecordUnavailable {
                        tx: tx_hex.clone(),
                        height: tx.prefix.pricing_record_height,
                    });
                }

                tallies.add(tx_type, tx.prefix.amount_burnt, tx.prefix.amount_minted);
                if let Some(supply) = ctx.supply {
                    reserve_ratio_satisfied(
                        supply,
                        ctx.history,
                        block_pricing,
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
                // `make sure there is no burnt/mint set for transfers` (audit
                // transactions may carry them) and `make sure no pr height
                // set` (for audits too).
                if !audit && (tx.prefix.amount_burnt != 0 || tx.prefix.amount_minted != 0) {
                    return Err(invalid("transfer carries conversion amounts".to_owned()));
                }
                if tx.prefix.pricing_record_height != 0 {
                    return Err(invalid(
                        "transfer carries a pricing record height".to_owned(),
                    ));
                }
                PricingRecordSource::NotRequired
            }
        };

        // RingCT. Audit transactions belong to HF8 and HF10 only and are
        // outside the `verRctSemanticsSimple2` port; a conversion whose
        // reference is outside a replay fixture has no rate to check.
        // A trusted bootstrap import still resolves every ring member (input
        // maturity and output existence) but skips the RingCT cryptography.
        let verify_crypto = !self.config.trusted_import;
        let checks_semantics = verify_crypto
            && !audit
            && (matches!(classification, TxClassification::Transfer(_)) || rate.is_some());
        if checks_semantics || ctx.ledger.is_some() {
            let rct = tx
                .rct()
                .map_err(|_| invalid("malformed Bulletproof+ RingCT sections".to_owned()))?;
            if checks_semantics {
                // The fork version matters: C++ did not verify the
                // Bulletproof+ equation before HF_VERSION_V6.
                verify_semantics_for_fork(tx, &rct, rate, hf_version)
                    .map_err(|error| invalid(format!("RingCT semantics: {error}")))?;
            }
            if let Some(ledger) = ctx.ledger {
                let rings = resolve_rings(tx, ctx, ledger).map_err(|error| match error {
                    RingError::Ledger(error) => error,
                    RingError::Invalid(reason) => invalid(reason),
                })?;
                if verify_crypto {
                    verify_clsags(tx, &rct, &rings)
                        .map_err(|error| invalid(format!("RingCT signatures: {error}")))?;
                }
            }
        }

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

/// Block level inputs shared by every transaction check.
struct TxContext<'a> {
    height: u64,
    hf_version: u8,
    referenced_pricing: &'a HashMap<u64, PricingRecord>,
    block_pricing: Option<&'a PricingRecord>,
    supply: Option<&'a CirculatingSupply>,
    history: &'a [PricingRecord],
    recent_timestamps: &'a [u64],
    now: Option<u64>,
    /// The ledger, only when it is complete enough to resolve rings.
    ledger: Option<&'a dyn LedgerView>,
    /// The ledger used for cross block key image checks, complete or not.
    spent: Option<&'a dyn LedgerView>,
}

/// Height `274662` supply quirks of the C++ reference: the reserve value
/// used for the HF3 price checks, and the reserve tally stored after it.
const SUPPLY_PATCH_HEIGHT: u64 = 274_662;
const SUPPLY_PATCH_PRICING_ZEPH: u64 = 1_355_089_748_476_055_537;
const SUPPLY_PATCH_TALLY_ZEPH: u64 = 1_355_092_382_175_150_195;

/// `get_block_vote`: a zero minor version votes for version one.
fn block_vote(header: &BlockHeader) -> u8 {
    if header.minor_version == 0 {
        1
    } else {
        header.minor_version
    }
}

/// Legacy (pre audit) tickers.
const LEGACY_TICKERS: [&[u8]; 4] = [b"ZEPH", b"ZEPHUSD", b"ZEPHRSV", b"ZYIELD"];
/// Current (audit era) tickers.
const CURRENT_TICKERS: [&[u8]; 4] = [b"ZPH", b"ZSD", b"ZRS", b"ZYS"];

/// The shape rules of `check_tx_semantic`, `check_tx_outputs`, and the
/// first half of `check_tx_inputs`.
fn check_transaction_shape(tx: &Transaction, hf_version: u8) -> Result<(), String> {
    // `check_tx_inputs`: min and max version by hard fork (ZR-05).
    let max_version = if hf_version < HF_VERSION_DJED {
        2
    } else {
        CURRENT_TRANSACTION_VERSION
    };
    let version = tx.prefix.version;
    if !(2..=max_version).contains(&version) {
        return Err(format!(
            "transaction version {version} is outside 2..={max_version}"
        ));
    }
    if hf_version == HF_VERSION_PAUSE {
        return Err("transactions are not allowed during the pause hard fork".to_owned());
    }
    if tx.prefix.vin.is_empty() {
        return Err("transaction has no inputs".to_owned());
    }
    if tx.prefix.vout.len() < 2 {
        return Err("transaction has fewer than two outputs".to_owned());
    }
    if tx.rct_type() != Some(zephyr_primitives::types::rct_type::BULLETPROOF_PLUS) {
        return Err("only Bulletproof+ RingCT is allowed".to_owned());
    }

    // Outputs: amounts, types, keys, and the per hard fork asset tags.
    for output in &tx.prefix.vout {
        if output.amount != 0 {
            return Err("RingCT outputs must have a zero amount".to_owned());
        }
        let TxOutTarget::TaggedKey {
            key, asset_type, ..
        } = &output.target
        else {
            return Err("outputs must be tagged key outputs".to_owned());
        };
        let tag = asset_type.as_slice();
        if hf_version < HF_VERSION_DJED && tag != b"ZEPH" {
            return Err("only ZEPH outputs are allowed before the Djed hard fork".to_owned());
        }
        if hf_version < HF_VERSION_V6 && tag == b"ZYIELD" {
            return Err("ZYIELD outputs are not allowed before hard fork 6".to_owned());
        }
        if hf_version < HF_VERSION_AUDIT && CURRENT_TICKERS.contains(&tag) {
            return Err("audit era tickers are not allowed before the audit hard fork".to_owned());
        }
        if hf_version >= HF_VERSION_V11 && LEGACY_TICKERS.contains(&tag) {
            return Err("legacy tickers are not allowed from hard fork 11".to_owned());
        }
        if !zephyr_crypto::check_key(&PublicKey(*key)) {
            return Err("output public key is not a valid point".to_owned());
        }
    }

    // Inputs: key inputs only, RingCT amounts, constant ring size sixteen,
    // distinct ring members, torsion free key images in strictly
    // descending order.
    let mut previous: Option<&Hash32> = None;
    for input in &tx.prefix.vin {
        let TxIn::Key {
            amount,
            key_offsets,
            k_image,
            ..
        } = input
        else {
            return Err("non-coinbase inputs must be key inputs".to_owned());
        };
        if *amount != 0 {
            return Err("RingCT inputs must have a zero amount".to_owned());
        }
        if key_offsets.len() != RING_SIZE {
            return Err(format!(
                "ring size {} is not {RING_SIZE}",
                key_offsets.len()
            ));
        }
        if key_offsets[1..].contains(&0) {
            return Err("transaction uses duplicate ring members".to_owned());
        }
        if !zephyr_crypto::is_in_main_subgroup(&PublicKey(*k_image)) {
            return Err("key image is not in the prime order subgroup".to_owned());
        }
        if let Some(previous) = previous {
            if k_image >= previous {
                return Err("key images must be unique and sorted in descending order".to_owned());
            }
        }
        previous = Some(k_image);
    }
    Ok(())
}

/// `check_tx_outputs`: a conversion carries at least four outputs, two or
/// more of each of its two asset types.
fn check_conversion_outputs(
    tx: &Transaction,
    classification: &TxClassification,
) -> Result<(), String> {
    let TxClassification::Conversion(tx_type) = classification else {
        return Ok(());
    };
    if tx.prefix.vout.len() < 4 {
        return Err("conversion transactions need at least four outputs".to_owned());
    }
    let (source, destination) = tx_type.assets();
    let mut counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for output in &tx.prefix.vout {
        if let Some(tag) = output.target.asset_type() {
            *counts.entry(tag).or_default() += 1;
        }
    }
    let count = |asset: Asset| {
        counts
            .iter()
            .filter(|(tag, _)| asset_from_tag(tag) == Some(asset))
            .map(|(_, count)| *count)
            .sum::<usize>()
    };
    if counts.len() != 2 || count(source) < 2 || count(destination) < 2 {
        return Err(
            "conversions need two or more outputs of both the source and destination asset"
                .to_owned(),
        );
    }
    Ok(())
}

fn asset_from_tag(tag: &[u8]) -> Option<Asset> {
    std::str::from_utf8(tag).ok().and_then(Asset::parse_any)
}

/// A ring resolution failure.
enum RingError {
    Ledger(ValidationError),
    Invalid(String),
}

impl From<ValidationError> for RingError {
    fn from(error: ValidationError) -> Self {
        Self::Ledger(error)
    }
}

/// `check_tx_input` and `scan_outputkeys_for_indexes`: resolve every ring
/// against the output index, check unlock times, the asset type (from HF7),
/// and the spendable age of the youngest member.
fn resolve_rings(
    tx: &Transaction,
    ctx: &TxContext<'_>,
    ledger: &dyn LedgerView,
) -> Result<Vec<Vec<[PublicKey; 2]>>, RingError> {
    let mut rings = Vec::with_capacity(tx.prefix.vin.len());
    let mut max_used_height = 0_u64;
    let adjusted_time = adjusted_time(ctx.height, ctx.recent_timestamps, ctx.now);
    for input in &tx.prefix.vin {
        let TxIn::Key {
            asset_type,
            key_offsets,
            ..
        } = input
        else {
            return Err(RingError::Invalid("non key input".to_owned()));
        };
        let mut ring = Vec::with_capacity(key_offsets.len());
        let mut absolute = 0_u64;
        for offset in key_offsets {
            absolute = absolute
                .checked_add(*offset)
                .ok_or_else(|| RingError::Invalid("ring member offset overflows".to_owned()))?;
            let member = ledger.output(absolute)?.ok_or_else(|| {
                RingError::Invalid(format!("ring member {absolute} does not exist"))
            })?;
            if !spendtime_unlocked(member.unlock_time, ctx.height, adjusted_time) {
                return Err(RingError::Invalid(format!(
                    "ring member {absolute} is locked until {}",
                    member.unlock_time
                )));
            }
            if ctx.hf_version >= HF_VERSION_V7 && member.asset_type != *asset_type {
                return Err(RingError::Invalid(format!(
                    "ring member {absolute} has the wrong asset type"
                )));
            }
            max_used_height = max_used_height.max(member.height);
            ring.push([PublicKey(member.key), PublicKey(member.commitment)]);
        }
        rings.push(ring);
    }
    if max_used_height.saturating_add(TX_SPENDABLE_AGE) > ctx.height {
        return Err(RingError::Invalid(
            "transaction spends at least one output which is too young".to_owned(),
        ));
    }
    Ok(rings)
}

/// `Blockchain::is_tx_spendtime_unlocked` for a block at `height`, where the
/// C++ `m_db->height()` equals the new block's height.
fn spendtime_unlocked(unlock_time: u64, height: u64, adjusted_time: u64) -> bool {
    if unlock_time < MAX_BLOCK_NUMBER {
        height
            .saturating_sub(1)
            .saturating_add(LOCKED_TX_ALLOWED_DELTA_BLOCKS)
            >= unlock_time
    } else {
        adjusted_time.saturating_add(LOCKED_TX_ALLOWED_DELTA_SECONDS) >= unlock_time
    }
}

/// `Blockchain::get_adjusted_time(height)`: the median of the last 60
/// timestamps projected forward, capped by the previous timestamp plus one
/// target, or the wall clock on a short chain.
fn adjusted_time(height: u64, recent_timestamps: &[u64], now: Option<u64>) -> u64 {
    let window = TIMESTAMP_CHECK_WINDOW;
    if height < window as u64 || recent_timestamps.len() < window {
        return now.unwrap_or(0);
    }
    let timestamps = &recent_timestamps[recent_timestamps.len() - window..];
    let median = crate::difficulty::median(timestamps)
        .saturating_add((window as u64 + 1) * TARGET_SECONDS / 2);
    let current = timestamps[window - 1].saturating_add(TARGET_SECONDS);
    current.min(median)
}

/// `MONEY_SUPPLY`: `(uint64_t)(-1)`.
pub const MONEY_SUPPLY: u64 = u64::MAX;
/// `EMISSION_SPEED_FACTOR_PER_MINUTE`.
pub const EMISSION_SPEED_FACTOR_PER_MINUTE: u32 = 21;
/// `FINAL_SUBSIDY_PER_MINUTE`.
pub const FINAL_SUBSIDY_PER_MINUTE: u64 = 300_000_000_000;
/// Reward of the genesis block, the `already_generated_coins == 0` branch of
/// `get_block_reward`.
pub const GENESIS_BLOCK_REWARD: u64 = 500_000_000_000_000_000;
/// `UNAUDITABLE_ZEPH_AMOUNT`, added to the base reward of the HF11 fork
/// block.
pub const UNAUDITABLE_ZEPH_AMOUNT: u64 = 1_921_650_000_000_000_000;

/// `get_block_reward` from `cryptonote_basic_impl.cpp`.
///
/// `median_weight` is `m_current_block_cumul_weight_median` (see
/// [`crate::difficulty::block_weight_limits`]) and `current_block_weight`
/// the cumulative block weight, the `get_transaction_weight` sum of the
/// block. The median is clamped up to `get_min_block_weight(version)`,
/// which is the same full reward zone for every hard fork version, so the
/// version argument of the C++ helper is not needed. A block no heavier
/// than the median receives the full base reward; a block heavier than
/// twice the median is invalid and yields `None`. A block in between
/// receives the quadratic penalty
/// `base * ((2 * median - weight) * weight) / median / median`, with the
/// `uint64_t` multiplicand wrapping like the C++ code and the product and
/// both divisions done in 128 bits exactly like `mul128` and `div128_64`.
#[must_use]
pub fn block_reward(
    median_weight: u64,
    current_block_weight: u64,
    already_generated_coins: u64,
) -> Option<u64> {
    let target_minutes = TARGET_SECONDS / 60;
    let emission_speed_factor = EMISSION_SPEED_FACTOR_PER_MINUTE - (target_minutes as u32 - 1);
    if already_generated_coins == 0 {
        return Some(GENESIS_BLOCK_REWARD);
    }
    let mut base_reward = (MONEY_SUPPLY - already_generated_coins) >> emission_speed_factor;
    if base_reward < FINAL_SUBSIDY_PER_MINUTE * target_minutes {
        base_reward = FINAL_SUBSIDY_PER_MINUTE * target_minutes;
    }
    // "make it soft"
    let median_weight = median_weight.max(crate::difficulty::full_reward_zone(0));
    if current_block_weight <= median_weight {
        return Some(base_reward);
    }
    let double_median = median_weight.wrapping_mul(2);
    if current_block_weight > double_median {
        return None;
    }
    let multiplicand = double_median
        .wrapping_sub(current_block_weight)
        .wrapping_mul(current_block_weight);
    let product = u128::from(base_reward) * u128::from(multiplicand);
    let reward = product / u128::from(median_weight) / u128::from(median_weight);
    u64::try_from(reward).ok()
}

/// `already_generated_coins` after a block: the parent value plus the base
/// reward, capped at `MONEY_SUPPLY`.
#[must_use]
pub fn next_generated_coins(already_generated_coins: u64, base_reward: u64) -> u64 {
    if base_reward < MONEY_SUPPLY - already_generated_coins {
        already_generated_coins + base_reward
    } else {
        MONEY_SUPPLY
    }
}

/// Per asset fee totals of a block, the C++ `fee_map`, keyed by the asset
/// type string exactly as C++ keys it.
pub type FeeMap = BTreeMap<String, u64>;

/// The `fee_map` key for a transaction whose source asset is `source`:
/// `tx_memory_pool::add_tx` stores the source asset type, and from the audit
/// hard fork on `handle_block_to_main_chain` renames the legacy names
/// (`ZEPH`, `ZEPHUSD`, `ZEPHRSV`, `ZYIELD`) to the current ones.
#[must_use]
pub fn fee_asset_key(source: Asset, hf_version: u8) -> &'static str {
    if hf_version >= HF_VERSION_AUDIT {
        source.ticker()
    } else {
        source.legacy_ticker()
    }
}

/// `fee_map[fee_asset_type] += fee`, wrapping like `uint64_t`.
pub fn add_fee(fee_map: &mut FeeMap, source: Asset, hf_version: u8, fee: u64) {
    let entry = fee_map
        .entry(fee_asset_key(source, hf_version).to_owned())
        .or_insert(0);
    *entry = entry.wrapping_add(fee);
}

/// `rct_signatures.txnFee`: the varint after the RingCT type byte, or zero
/// for a transaction without RingCT signatures.
pub fn transaction_fee(tx: &Transaction) -> Result<u64, &'static str> {
    match tx.rct_base.split_first() {
        None | Some((&zephyr_primitives::types::rct_type::NULL, _)) => Ok(0),
        Some((_, rest)) => zephyr_primitives::varint::decode(rest)
            .map(|(fee, _)| fee)
            .map_err(|_| "RingCT fee is not a valid varint"),
    }
}

/// `get_deterministic_keypair_from_height(height)` secret key: the height in
/// the low eight little endian bytes.
fn deterministic_secret(height: u64) -> Option<SecretKey> {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&height.to_le_bytes());
    SecretKey::from_bytes(bytes).ok()
}

/// `validate_governance_reward_key`: whether `output_key` is the one time
/// key `construct_miner_tx` derives for `address` from the deterministic
/// height keypair at `output_index`. Any parse or derivation failure is a
/// mismatch, as in C++.
#[must_use]
pub fn governance_reward_key_matches(
    height: u64,
    address: &str,
    output_index: u64,
    output_key: &Hash32,
) -> bool {
    let Some(secret) = deterministic_secret(height) else {
        return false;
    };
    let Ok(address) = Address::decode(address) else {
        return false;
    };
    let Ok(derivation) = key_derivation(&address.view, &secret) else {
        return false;
    };
    derive_public_key(&derivation, output_index, &address.spend)
        .is_ok_and(|key| key.0 == *output_key)
}

/// The asset type string of a coinbase output.
fn output_asset(output: &zephyr_primitives::TxOut) -> Option<&[u8]> {
    match &output.target {
        TxOutTarget::TaggedKey { asset_type, .. } => Some(asset_type),
        _ => None,
    }
}

fn reward_error<T>(reason: impl Into<String>) -> Result<T, ValidationError> {
    Err(ValidationError::MinerReward(reason.into()))
}

/// `Blockchain::validate_miner_transaction` for a block at `height`.
///
/// `base_reward` is the `get_block_reward` result for the block (the caller
/// computes it from the parent `already_generated_coins` and the median
/// weight) and `fee_map` the per asset fee totals of its transactions. The
/// rules, in the C++ order:
///
/// - the output count is one miner output (two before HF6, and two at the
///   HF11 fork block) plus one output per non native fee asset,
/// - the first output is `ZPH` from the audit fork on and `ZEPH` before;
///   before HF6 the second output is the `ZEPH` governance reward paid to
///   the governance wallet; at the HF11 fork block the second output is the
///   `ZPH` unauditable payout to the second governance wallet,
/// - every extra output pays exactly the fee of its non native asset,
/// - the native outputs sum to `base_reward - reserve_reward - yield_reward
///   + fee` (plus the unauditable amount at the fork block), formed in
///   wrapping `uint64_t` arithmetic like C++ (`ZEPH-CSB-005`),
/// - from the Djed fork on, no output may pay an asset that paid no fee or
///   more than its fee.
///
/// The output layout checks are skipped for the genesis block, where
/// `already_generated_coins` is zero. No HF12 rule is applied.
pub fn validate_miner_reward(
    tx: &Transaction,
    height: u64,
    hf_version: u8,
    base_reward: u64,
    fee_map: &FeeMap,
    network: Network,
) -> Result<(), ValidationError> {
    let unique_assets: BTreeSet<&[u8]> = fee_map
        .keys()
        .map(String::as_bytes)
        .filter(|asset| *asset != b"ZEPH" && *asset != b"ZPH")
        .collect();
    let fork_block = height == HF_VERSION_V11_FORK_HEIGHT;
    let base_outputs = if hf_version >= HF_VERSION_V6 && !fork_block {
        1
    } else {
        2
    };
    let vout = &tx.prefix.vout;
    let output_size = vout.len();
    let expected_output_size = base_outputs + unique_assets.len();
    // `already_generated_coins != 0` holds for every block but genesis.
    let generated = height != 0;
    if generated && output_size != expected_output_size {
        return reward_error(format!(
            "coinbase has {output_size} outputs, expected {expected_output_size}"
        ));
    }

    let mut money_in_use: BTreeMap<&[u8], u64> = BTreeMap::new();
    for output in vout {
        let Some(asset) = output_asset(output) else {
            return reward_error("coinbase output is not a tagged key output");
        };
        let entry = money_in_use.entry(asset).or_insert(0);
        *entry = entry.wrapping_add(output.amount);
    }
    let fee = |asset: &[u8]| {
        core::str::from_utf8(asset)
            .ok()
            .and_then(|asset| fee_map.get(asset))
            .copied()
            .unwrap_or(0)
    };
    let output_key = |index: usize| match &vout[index].target {
        TxOutTarget::TaggedKey { key, .. } => *key,
        _ => [0; 32],
    };

    if generated {
        let first = output_asset(&vout[0]).unwrap_or_default();
        if hf_version >= HF_VERSION_AUDIT {
            if first != b"ZPH" {
                return reward_error("first output of a miner tx must be ZPH");
            }
            if fork_block {
                if output_asset(&vout[1]).unwrap_or_default() != b"ZPH" {
                    return reward_error("second output of a miner tx must be ZPH");
                }
                if vout[1].amount != UNAUDITABLE_ZEPH_AMOUNT {
                    return reward_error(format!(
                        "unauditable ZEPH amount is {}, expected {UNAUDITABLE_ZEPH_AMOUNT}",
                        vout[1].amount
                    ));
                }
                if !governance_reward_key_matches(
                    height,
                    network.config().governance_wallet_2,
                    1,
                    &output_key(1),
                ) {
                    return reward_error("governance reward public key incorrect (vout[1])");
                }
            }
        } else if hf_version >= HF_VERSION_V6 {
            if first != b"ZEPH" {
                return reward_error("first output of a miner tx must be ZEPH");
            }
        } else {
            let second = output_asset(&vout[1]).unwrap_or_default();
            if first != b"ZEPH" || second != b"ZEPH" {
                return reward_error("first and second outputs of a miner tx must be ZEPH");
            }
            let governance_reward = zephyr_djed::governance_reward(base_reward);
            if vout[1].amount != governance_reward {
                return reward_error(format!(
                    "governance reward is {}, expected {governance_reward}",
                    vout[1].amount
                ));
            }
            if !governance_reward_key_matches(
                height,
                network.config().governance_wallet,
                1,
                &output_key(1),
            ) {
                return reward_error("governance reward public key incorrect (vout[1])");
            }
        }

        if !unique_assets.is_empty() {
            for (index, output) in vout.iter().enumerate().skip(base_outputs) {
                let asset = output_asset(output).unwrap_or_default();
                if asset == b"ZEPH" || asset == b"ZPH" {
                    return reward_error(format!(
                        "native asset not allowed in additional miner output {index}"
                    ));
                }
                if output.amount != fee(asset) {
                    return reward_error(format!(
                        "miner fee output {index} pays {}, expected {}",
                        output.amount,
                        fee(asset)
                    ));
                }
            }
        }
    }

    let reserve_reward = if hf_version >= HF_VERSION_DJED {
        zephyr_djed::reserve_reward(base_reward, hf_version)
    } else {
        0
    };
    let yield_reward = if hf_version >= HF_VERSION_V6 {
        zeph_yield_reward(base_reward)
    } else {
        0
    };
    // `ZEPH-CSB-005`: the C++ sum is plain `uint64_t` arithmetic and wraps.
    let miner_share = base_reward
        .wrapping_sub(reserve_reward)
        .wrapping_sub(yield_reward);
    let (native, expected): (&[u8], u64) = if fork_block {
        (
            b"ZPH",
            miner_share
                .wrapping_add(fee(b"ZPH"))
                .wrapping_add(UNAUDITABLE_ZEPH_AMOUNT),
        )
    } else if hf_version >= HF_VERSION_AUDIT {
        (b"ZPH", miner_share.wrapping_add(fee(b"ZPH")))
    } else {
        (b"ZEPH", miner_share.wrapping_add(fee(b"ZEPH")))
    };
    let paid = money_in_use.get(native).copied().unwrap_or(0);
    if paid != expected {
        return reward_error(format!(
            "coinbase pays {paid} {}, expected {expected}",
            String::from_utf8_lossy(native)
        ));
    }

    if hf_version >= HF_VERSION_DJED {
        for (asset, amount) in &money_in_use {
            if *asset == b"ZEPH" || *asset == b"ZPH" {
                continue;
            }
            if !unique_assets.contains(asset) {
                return reward_error(format!(
                    "coinbase pays {} without a fee in that asset",
                    String::from_utf8_lossy(asset)
                ));
            }
            if *amount > fee(asset) {
                return reward_error(format!(
                    "coinbase pays {amount} {}, more than the {} in fees",
                    String::from_utf8_lossy(asset),
                    fee(asset)
                ));
            }
        }
    }
    Ok(())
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

impl TxClassification {
    /// Source and destination assets.
    #[must_use]
    pub fn assets(&self) -> (Asset, Asset) {
        match self {
            Self::Transfer(asset) | Self::Audit(asset) => (*asset, *asset),
            Self::Conversion(tx_type) => tx_type.assets(),
        }
    }
}

/// `get_tx_asset_types` followed by `get_tx_type`, comparing raw tags like
/// the C++ code.
///
/// Classifying by parsed [`Asset`] instead (as before 08b) conflated `ZEPH`
/// with `ZPH`: an HF8 or HF10 audit with change (`ZEPH -> {ZPH, ZEPH}`) was
/// rejected and mixed legacy/current conversions such as `ZEPH -> ZSD` were
/// accepted (`ZEPH-RS-11` / `ZR-23`).
fn classify_transaction(tx: &Transaction) -> Result<TxClassification, &'static str> {
    let mut sources: BTreeSet<&[u8]> = BTreeSet::new();
    for input in &tx.prefix.vin {
        match input {
            TxIn::Gen { .. } => return Err("txin_gen is only allowed in the coinbase"),
            TxIn::Key { asset_type, .. } => {
                sources.insert(asset_type.as_slice());
            }
            TxIn::ToScript { .. } | TxIn::ToScriptHash { .. } => {
                return Err("script inputs are not supported");
            }
        }
    }
    let mut sources = sources.into_iter();
    let (Some(source), None) = (sources.next(), sources.next()) else {
        return Err("transaction must have exactly one source asset");
    };

    let mut destinations: BTreeSet<&[u8]> = BTreeSet::new();
    for output in &tx.prefix.vout {
        match &output.target {
            TxOutTarget::TaggedKey { asset_type, .. } => {
                destinations.insert(asset_type.as_slice());
            }
            TxOutTarget::ToScript(_) | TxOutTarget::ToScriptHash(_) => {
                return Err("script outputs are not supported");
            }
        }
    }
    let destinations: Vec<&[u8]> = destinations.into_iter().collect();
    let destination = match destinations.as_slice() {
        [] => return Err("transaction has no destination asset"),
        [only] if *only == source => source,
        [_] => return Err("conversion without change is not allowed"),
        [first, second] if *first == source => *second,
        [first, second] if *second == source => *first,
        [_, _] => return Err("conversion outputs must include the source asset"),
        _ => return Err("transaction has too many destination assets"),
    };
    let supported = |tag: &[u8]| LEGACY_TICKERS.contains(&tag) || CURRENT_TICKERS.contains(&tag);
    if !supported(source) {
        return Err("unknown source asset");
    }
    if !supported(destination) {
        return Err("unknown destination asset");
    }
    let asset = |tag: &[u8]| asset_from_tag(tag).ok_or("unknown asset");
    if source == destination {
        return Ok(TxClassification::Transfer(asset(source)?));
    }
    let pair = (source, destination);
    let audit = [
        (&b"ZEPH"[..], &b"ZPH"[..]),
        (b"ZEPHUSD", b"ZSD"),
        (b"ZEPHRSV", b"ZRS"),
        (b"ZYIELD", b"ZYS"),
    ];
    if audit.contains(&pair) {
        return Ok(TxClassification::Audit(asset(source)?));
    }
    let legacy = LEGACY_TICKERS.contains(&source) && LEGACY_TICKERS.contains(&destination);
    let current = CURRENT_TICKERS.contains(&source) && CURRENT_TICKERS.contains(&destination);
    if !legacy && !current {
        return Err("unsupported asset conversion");
    }
    TransactionType::from_asset_pair(asset(source)?, asset(destination)?)
        .map(TxClassification::Conversion)
        .ok_or("unsupported asset conversion")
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

    /// A valid prime order point (the Ed25519 base point), used for output
    /// keys.
    fn base_point() -> Hash32 {
        zephyr_crypto::public_key_from_secret(&zephyr_crypto::SecretKey(scalar(1))).0
    }

    fn scalar(value: u8) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        bytes[0] = value;
        bytes
    }

    /// Distinct prime order key images in descending byte order.
    fn key_images(count: usize) -> Vec<Hash32> {
        let mut images: Vec<Hash32> = (0..count)
            .map(|index| {
                zephyr_crypto::public_key_from_secret(&zephyr_crypto::SecretKey(scalar(
                    index as u8 + 2,
                )))
                .0
            })
            .collect();
        images.sort_unstable_by(|left, right| right.cmp(left));
        images
    }

    fn tx(inputs: &[&str], outputs: &[&str]) -> Transaction {
        let images = key_images(inputs.len());
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: 0,
                vin: inputs
                    .iter()
                    .zip(images)
                    .map(|(asset, k_image)| TxIn::Key {
                        amount: 0,
                        asset_type: asset.as_bytes().to_vec(),
                        key_offsets: vec![1; RING_SIZE],
                        k_image,
                    })
                    .collect(),
                vout: outputs
                    .iter()
                    .map(|asset| TxOut {
                        amount: 0,
                        target: TxOutTarget::TaggedKey {
                            key: base_point(),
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

    /// 05c item 6 and `ZEPH-RS-11` / `ZR-23`: classification compares raw
    /// tags like `get_tx_asset_types` and `get_tx_type`, never panics, and
    /// rejects mixed legacy and current conversions.
    #[test]
    fn classify_transaction_follows_the_raw_tag_rules() {
        // `ZPH -> {ZEPH, ZPH}`: destination `ZEPH`, which `get_tx_type`
        // rejects.
        assert_eq!(
            classify_transaction(&tx(&["ZPH"], &["ZEPH", "ZPH"])),
            Err("unsupported asset conversion")
        );
        assert!(classify_transaction(&tx(&["ZPH", "ZEPH"], &["ZPH"])).is_err());
        assert!(classify_transaction(&tx(&[], &["ZPH"])).is_err());
        assert!(classify_transaction(&tx(&["ZPH"], &[])).is_err());
        assert!(classify_transaction(&tx(&["ZPH"], &["ZSD"])).is_err());
        assert!(classify_transaction(&tx(&["ZPH"], &["ZSD", "ZRS"])).is_err());
        assert!(classify_transaction(&tx(&["ZPH"], &["ZPH", "ZSD", "ZRS"])).is_err());
        assert!(classify_transaction(&tx(&["\u{ff}"], &["ZPH"])).is_err());
        assert!(classify_transaction(&tx(&["NOPE"], &["NOPE"])).is_err());
        // Mixed legacy and current tickers are not a conversion type.
        assert!(classify_transaction(&tx(&["ZEPH"], &["ZEPH", "ZSD"])).is_err());
        assert!(classify_transaction(&tx(&["ZPH"], &["ZPH", "ZEPHUSD"])).is_err());

        assert_eq!(
            classify_transaction(&tx(&["ZPH"], &["ZPH"])),
            Ok(TxClassification::Transfer(Asset::Zph))
        );
        assert_eq!(
            classify_transaction(&tx(&["ZPH"], &["ZSD", "ZPH"])),
            Ok(TxClassification::Conversion(TransactionType::MintStable))
        );
        assert_eq!(
            classify_transaction(&tx(&["ZEPH"], &["ZEPH", "ZEPHUSD"])),
            Ok(TxClassification::Conversion(TransactionType::MintStable))
        );
        // An audit without change is a single destination that differs from
        // the source, which `get_tx_asset_types` rejects as a conversion
        // without change. (The pre-08b classifier accepted it.)
        assert_eq!(
            classify_transaction(&tx(&["ZEPH"], &["ZPH"])),
            Err("conversion without change is not allowed")
        );
    }

    /// `ZEPH-RS-11`: an HF8 or HF10 audit with change (`ZEPH -> {ZPH,
    /// ZEPH}`) is an audit, as in C++, not a malformed conversion.
    #[test]
    fn zeph_rs_11_audit_with_change_is_an_audit() {
        assert_eq!(
            classify_transaction(&tx(&["ZEPH"], &["ZPH", "ZEPH"])),
            Ok(TxClassification::Audit(Asset::Zph))
        );
        assert_eq!(
            classify_transaction(&tx(&["ZEPHUSD"], &["ZSD", "ZEPHUSD"])),
            Ok(TxClassification::Audit(Asset::Zsd))
        );
        // The shape rules accept it at both audit hard forks.
        let audit = tx(&["ZEPH"], &["ZPH", "ZEPH"]);
        assert_eq!(check_transaction_shape(&audit, HF_VERSION_AUDIT), Ok(()));
        assert_eq!(
            check_transaction_shape(&audit, HF_VERSION_AUDIT_EXTENSION),
            Ok(())
        );
    }

    /// `ZR-05`: non-coinbase versions are `2..=2` before HF3 and `2..=3`
    /// from it; 0, 1, and 200 are always rejected.
    #[test]
    fn zr_05_transaction_versions_are_bounded_by_hard_fork() {
        let mut transfer = tx(&["ZPH"], &["ZPH", "ZPH"]);
        for (version, hf, ok) in [
            (0_u64, 11_u8, false),
            (1, 11, false),
            (2, 11, true),
            (3, 11, true),
            (4, 11, false),
            (200, 11, false),
            (3, 2, false),
        ] {
            transfer.prefix.version = version;
            let mut shaped = transfer.clone();
            if hf < HF_VERSION_DJED {
                for output in &mut shaped.prefix.vout {
                    if let TxOutTarget::TaggedKey { asset_type, .. } = &mut output.target {
                        *asset_type = b"ZEPH".to_vec();
                    }
                }
                for input in &mut shaped.prefix.vin {
                    if let TxIn::Key { asset_type, .. } = input {
                        *asset_type = b"ZEPH".to_vec();
                    }
                }
            }
            assert_eq!(
                check_transaction_shape(&shaped, hf).is_ok(),
                ok,
                "version {version} at HF{hf}"
            );
        }
    }

    /// `ZEPH-RS-02` / `ZR-02`: the `check_tx_semantic`, `check_tx_outputs`,
    /// and `check_tx_inputs` shape rules.
    #[test]
    fn zeph_rs_02_transaction_shape_rules() {
        let good = tx(&["ZPH", "ZPH"], &["ZPH", "ZPH"]);
        assert_eq!(check_transaction_shape(&good, 11), Ok(()));

        let reject = |tx: &Transaction, hf: u8| check_transaction_shape(tx, hf).unwrap_err();

        // Ring size must be exactly 16.
        for size in [1, 15, 17] {
            let mut bad = good.clone();
            if let TxIn::Key { key_offsets, .. } = &mut bad.prefix.vin[0] {
                *key_offsets = vec![1; size];
            }
            assert!(reject(&bad, 11).contains("ring size"));
        }
        // Duplicate ring members.
        let mut bad = good.clone();
        if let TxIn::Key { key_offsets, .. } = &mut bad.prefix.vin[0] {
            key_offsets[5] = 0;
        }
        assert!(reject(&bad, 11).contains("duplicate ring members"));
        // Non-zero RingCT input or output amounts.
        let mut bad = good.clone();
        if let TxIn::Key { amount, .. } = &mut bad.prefix.vin[0] {
            *amount = 5;
        }
        assert!(reject(&bad, 11).contains("zero amount"));
        let mut bad = good.clone();
        bad.prefix.vout[0].amount = 5;
        assert!(reject(&bad, 11).contains("zero amount"));
        // Intra transaction double spend and unsorted key images.
        let mut bad = good.clone();
        let first = match &bad.prefix.vin[0] {
            TxIn::Key { k_image, .. } => *k_image,
            _ => unreachable!(),
        };
        if let TxIn::Key { k_image, .. } = &mut bad.prefix.vin[1] {
            *k_image = first;
        }
        assert!(reject(&bad, 11).contains("sorted"));
        let mut bad = good.clone();
        bad.prefix.vin.reverse();
        assert!(reject(&bad, 11).contains("sorted"));
        // A key image of small order (y = -1) is outside the subgroup.
        let mut torsion = [0xff_u8; 32];
        torsion[0] = 0xec;
        torsion[31] = 0x7f;
        let mut bad = tx(&["ZPH"], &["ZPH", "ZPH"]);
        if let TxIn::Key { k_image, .. } = &mut bad.prefix.vin[0] {
            *k_image = torsion;
        }
        assert!(reject(&bad, 11).contains("subgroup"));
        // An output key that is not a point.
        let mut bad = good.clone();
        if let TxOutTarget::TaggedKey { key, .. } = &mut bad.prefix.vout[0].target {
            *key = [0xff; 32];
        }
        assert!(reject(&bad, 11).contains("valid point"));
        // One output, no inputs, or a non Bulletproof+ RingCT type.
        assert!(reject(&tx(&["ZPH"], &["ZPH"]), 11).contains("two outputs"));
        let mut bad = good.clone();
        bad.prefix.vin.clear();
        assert!(reject(&bad, 11).contains("no inputs"));
        let mut bad = good.clone();
        bad.rct_base = vec![zephyr_primitives::types::rct_type::NULL];
        assert!(reject(&bad, 11).contains("Bulletproof+"));
        // Any transaction during the pause.
        assert!(reject(&good, HF_VERSION_PAUSE).contains("pause"));
    }

    /// `ZEPH-RS-11` / `ZR-23`: output asset tags are gated by hard fork as
    /// in `check_tx_outputs`.
    #[test]
    fn zeph_rs_11_output_tickers_are_gated_by_hard_fork() {
        let shape = |input: &str, outputs: &[&str], hf: u8| {
            check_transaction_shape(&tx(&[input], outputs), hf)
        };
        // HF11 rejects every legacy ticker.
        for legacy in ["ZEPH", "ZEPHUSD", "ZEPHRSV", "ZYIELD"] {
            assert!(shape(legacy, &[legacy, legacy], 11).is_err(), "{legacy}");
        }
        // Audit era tickers are rejected before HF8.
        for current in ["ZPH", "ZSD", "ZRS", "ZYS"] {
            assert!(shape(current, &[current, current], 7).is_err(), "{current}");
        }
        // ZYIELD only from HF6, and only ZEPH before HF3.
        assert!(shape("ZYIELD", &["ZYIELD", "ZYIELD"], 5).is_err());
        assert!(shape("ZYIELD", &["ZYIELD", "ZYIELD"], 6).is_ok());
        assert!(shape("ZEPHUSD", &["ZEPHUSD", "ZEPHUSD"], 2).is_err());
        assert!(shape("ZEPH", &["ZEPH", "ZEPH"], 2).is_ok());
        assert!(shape("ZPH", &["ZPH", "ZPH"], 11).is_ok());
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

    fn header(major: u8, minor: u8) -> BlockHeader {
        BlockHeader {
            major_version: major,
            minor_version: minor,
            timestamp: 1_800_000_000,
            prev_id: [0; 32],
            nonce: 0,
            pricing_record: vec![0; pricing_record_size(major)],
        }
    }

    /// `ZEPH-RS-11` / `ZR-23`: `HardFork::do_check` requires the vote
    /// (`minor_version`, zero read as one) to be at least the version.
    #[test]
    fn zeph_rs_11_minor_version_vote_must_reach_the_hard_fork() {
        let validator = BlockValidator::new(ValidatorConfig {
            hf_override: Some(11),
            ..ValidatorConfig::replay(Network::Fakechain, "")
        });
        let check = |minor: u8| {
            validator.validate_header(&header(11, minor), 1, None, &[], &[], None, None, None)
        };
        assert_eq!(
            check(10),
            Err(ValidationError::VoteTooLow {
                vote: 10,
                version: 11
            })
        );
        assert_eq!(
            check(0),
            Err(ValidationError::VoteTooLow {
                vote: 1,
                version: 11
            })
        );
        assert!(check(11).is_ok());
        assert!(check(12).is_ok());
        assert_eq!(block_vote(&header(1, 0)), 1);
    }

    /// `ZR-12` / `ZEPH-RS-11`: an empty pricing record (oracle outage) is
    /// valid at every hard fork from HF3, in both policies.
    #[test]
    fn zr_12_empty_pricing_record_is_accepted_after_the_djed_fork() {
        for config in [
            ValidatorConfig::replay(Network::Fakechain, ""),
            ValidatorConfig::for_network(Network::Fakechain),
        ] {
            assert!(config.allow_empty_pricing_record);
            for hf in [HF_VERSION_DJED, HF_VERSION_PR_UPDATE, HF_VERSION_V6, 11] {
                let validator = BlockValidator::new(ValidatorConfig {
                    hf_override: Some(hf),
                    ..config.clone()
                });
                let validated = validator
                    .validate_header(&header(hf, hf), 1, None, &[], &[], None, None, None)
                    .unwrap();
                assert_eq!(validated.pricing_record, None);
            }
        }
    }

    /// `ZEPH-RS-11`: the reserve reward is still accounted for a block with
    /// an empty pricing record; only the ZSD yield reward is suppressed.
    #[test]
    fn zeph_rs_11_empty_pricing_record_still_pays_the_reserve_reward() {
        let rewards = BlockRewards::split(10 * COIN, 11, &PricingRecord::default());
        assert!(rewards.reserve_reward > 0);
        assert_eq!(rewards.yield_reward_zsd, 0);
    }

    fn record() -> PricingRecord {
        PricingRecord {
            spot: 2_000_000_000_000,
            moving_average: 1_000_000_000_000,
            stable: 500_000_000_000,
            stable_ma: 400_000_000_000,
            reserve: 600_000_000_000,
            reserve_ma: 300_000_000_000,
            reserve_ratio: 4_000_000_000_000,
            reserve_ratio_ma: 3_000_000_000_000,
            yield_price: 1_000_000_000_000,
            timestamp: 1,
            signature: [0; 64],
        }
    }

    /// `ZEPH-RS-03`: with the full history required, fewer than 719 records
    /// force every moving average to zero, as `get_moving_average_*` does.
    #[test]
    fn zeph_rs_03_moving_averages_must_be_zero_below_a_full_window() {
        let strict = BlockValidator::new(ValidatorConfig {
            require_supply: false,
            ..ValidatorConfig::for_network(Network::Fakechain)
        });
        let history = vec![record(); MOVING_AVERAGE_WINDOW - 1];
        let error = strict
            .validate_derived_pricing(&record(), 10, 11, &history, None)
            .unwrap_err();
        assert!(matches!(
            error,
            ValidationError::PricingFieldMismatch { expected: 0, .. }
        ));
        let mut zeroed = record();
        zeroed.moving_average = 0;
        zeroed.stable_ma = 0;
        zeroed.reserve_ma = 0;
        zeroed.reserve_ratio_ma = 0;
        strict
            .validate_derived_pricing(&zeroed, 10, 11, &history, None)
            .unwrap();
        // A partial window replay fixture keeps skipping the averages.
        let replay = BlockValidator::new(ValidatorConfig::replay(Network::Fakechain, ""));
        replay
            .validate_derived_pricing(&record(), 10, 11, &history, None)
            .unwrap();
    }

    /// `ZEPH-RS-03`: the production policy refuses to skip the supply derived
    /// fields when the reserve supply is unknown.
    #[test]
    fn zeph_rs_03_unknown_supply_fails_closed_in_production() {
        let strict = BlockValidator::new(ValidatorConfig::for_network(Network::Fakechain));
        assert_eq!(
            strict.validate_derived_pricing(&record(), 42, 11, &[], None),
            Err(ValidationError::SupplyUnavailable(42))
        );
        // Before the Djed fork there is nothing to check.
        strict
            .validate_derived_pricing(&record(), 42, 2, &[], None)
            .unwrap();
    }

    /// HF3 and HF4 pin fields to zero exactly like the C++ branches.
    #[test]
    fn hf3_and_hf4_pin_ratio_fields_to_zero() {
        let validator = BlockValidator::new(ValidatorConfig::replay(Network::Fakechain, ""));
        assert!(matches!(
            validator.validate_derived_pricing(&record(), 1, HF_VERSION_PR_UPDATE, &[], None),
            Err(ValidationError::PricingFieldMismatch {
                field: "reserve_ratio_ma",
                ..
            })
        ));
        assert!(matches!(
            validator.validate_derived_pricing(&record(), 1, HF_VERSION_DJED, &[], None),
            Err(ValidationError::PricingFieldMismatch {
                field: "reserve_ratio",
                ..
            })
        ));
    }

    /// `get_block_reward`: genesis, the emission curve, the tail emission,
    /// the penalty, and the hard weight limit.
    #[test]
    fn block_reward_matches_get_block_reward() {
        assert_eq!(block_reward(0, 0, 0), Some(GENESIS_BLOCK_REWARD));
        let generated = GENESIS_BLOCK_REWARD;
        let base = (u64::MAX - generated) >> 20;
        assert_eq!(block_reward(0, 1_000, generated), Some(base));
        // Tail emission floor: 0.6 ZPH per two minute block.
        assert_eq!(
            block_reward(0, 1_000, u64::MAX - 1),
            Some(2 * FINAL_SUBSIDY_PER_MINUTE)
        );
        // Penalty: weight w above the 300 kB median m pays
        // base * (2m - w) * w / m^2.
        let median = 300_000_u64;
        let weight = 450_000_u64;
        let expected = u128::from(base) * u128::from((2 * median - weight) * weight)
            / u128::from(median)
            / u128::from(median);
        assert_eq!(
            block_reward(median, weight, generated),
            Some(expected as u64)
        );
        assert_eq!(block_reward(median, 2 * median + 1, generated), None);
        assert_eq!(next_generated_coins(10, 5), 15);
        assert_eq!(next_generated_coins(u64::MAX - 3, 5), u64::MAX);
    }

    /// `is_tx_spendtime_unlocked` and `get_adjusted_time`.
    #[test]
    fn unlock_times_follow_is_tx_spendtime_unlocked() {
        assert!(spendtime_unlocked(0, 100, 0));
        assert!(spendtime_unlocked(100, 100, 0));
        assert!(!spendtime_unlocked(101, 100, 0));
        let time_lock = MAX_BLOCK_NUMBER + 1_000;
        assert!(spendtime_unlocked(time_lock, 100, time_lock - 120));
        assert!(!spendtime_unlocked(time_lock, 100, time_lock - 121));

        assert_eq!(adjusted_time(10, &[1, 2, 3], Some(77)), 77);
        let timestamps: Vec<u64> = (0..60).map(|index| 1_000 + index * 120).collect();
        let median = crate::difficulty::median(&timestamps) + 61 * 120 / 2;
        let current = timestamps[59] + 120;
        assert_eq!(adjusted_time(100, &timestamps, None), median.min(current));
    }
}
