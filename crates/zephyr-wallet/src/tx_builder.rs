//! Pure Rust replacement for the `wallet2` transaction pipeline.
//!
//! Every step follows `../reference/zephyr/src/wallet/wallet2.cpp` and
//! `../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp`:
//!
//! 1. [`GammaPicker`] is `gamma_picker`: Miller et al. gamma decoy ages over
//!    the per-asset RingCT output distribution.
//! 2. [`DecoySelector`] is the RingCT branch of `wallet2::get_outs`: decoys
//!    are picked in the asset-specific index space, fetched with
//!    `/get_outs.bin`, filtered by `tx_add_fake_output`, and the ring is
//!    sorted by global output id.
//! 3. [`construct_transaction`] is `construct_tx_with_tx_key` plus
//!    `genRctSimple`: shuffled destinations, key-image sorted inputs, view
//!    tags, encrypted payment ids, one padded aggregate Bulletproof+, Zephyr
//!    conversion mask scaling with `maskSums`, and CLSAG signatures.
//! 4. [`TxBuilder`] is the `create_transactions_2` / `create_transactions_all`
//!    planner: input selection, `estimate_tx_weight` fees with the BP+
//!    clawback, change, the conversion dummy outputs, and splitting.
//!
//! Every built transaction is re-verified with the consensus verifier in
//! `zephyr_crypto::ringct` before it is returned.

use std::collections::HashSet;

use rand_core::{CryptoRng, OsRng, RngCore};
use rand_distr::{Distribution, Gamma};
use zephyr_crypto::bulletproofs_plus::prove_plus;
use zephyr_crypto::clsag::{build_decoys, ClsagSigningInput};
use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::ringct::{self, scaled_output_mask, sum_secret_keys, wire_proof};
use zephyr_crypto::{
    commitment_mask, derivation_to_secret_key, derive_public_key, derive_view_tag, encode_ecdh_v2,
    encrypt_payment_id, generate_key_image, is_in_main_subgroup, key_derivation,
    public_key_from_secret, random_secret_key, scalar_mult_key, Address, AddressKind, Hash,
    KeyImage, PublicKey, SecretKey,
};
use zephyr_djed::{
    conversion_rate, converted_amount, fee_in_asset_equivalent, reserve_ratio_satisfied,
    CirculatingSupply, TransactionType,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::HF_VERSION_DJED;
use zephyr_primitives::rct::{EcdhInfo, RctSigBase, RctSigPrunable, RctType};
use zephyr_primitives::{
    Asset, Network, Transaction, TransactionPrefix, TxIn, TxOut, TxOutTarget, Writer,
};

use crate::ledger::BalanceTracker;
use crate::scanner::WalletScanner;
use crate::transaction::OwnedOutput;
use crate::WalletError;

/// `wallet2::get_min_ring_size` and `get_max_ring_size`.
pub const DEFAULT_RING_SIZE: usize = 16;
/// `GAMMA_SHAPE`.
pub const GAMMA_SHAPE: f64 = 19.28;
/// `GAMMA_SCALE`.
pub const GAMMA_SCALE: f64 = 1.0 / 1.61;
/// `DIFFICULTY_TARGET_V2`.
pub const DIFFICULTY_TARGET_V2: u64 = 120;
/// `CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE`.
pub const CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE: u64 = 10;
/// `CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW`.
pub const CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW: u64 = 60;
/// `DEFAULT_UNLOCK_TIME`.
pub const DEFAULT_UNLOCK_TIME: u64 = CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE * DIFFICULTY_TARGET_V2;
/// `RECENT_SPEND_WINDOW`.
pub const RECENT_SPEND_WINDOW: u64 = 15 * DIFFICULTY_TARGET_V2;
/// `BULLETPROOF_PLUS_MAX_OUTPUTS`.
pub const BULLETPROOF_PLUS_MAX_OUTPUTS: usize = 16;
/// `MAX_TX_EXTRA_SIZE`.
pub const MAX_TX_EXTRA_SIZE: usize = 1060;
/// `FEE_PER_BYTE`, used when the daemon cannot estimate fees.
pub const FEE_PER_BYTE: u64 = 300_000;
/// Conversion amounts may carry at most four decimals (`dt.amount % 100000000`).
pub const CONVERSION_AMOUNT_QUANTUM: u64 = 100_000_000;
/// `get_upper_transaction_weight_limit`: `300000 / 2 - 600`.
pub const UPPER_TRANSACTION_WEIGHT_LIMIT: u64 = 300_000 / 2 - 600;
/// `TX_WEIGHT_TARGET(upper_transaction_weight_limit)`.
pub const TX_WEIGHT_TARGET: u64 = UPPER_TRANSACTION_WEIGHT_LIMIT * 2 / 3;
/// Build attempts allowed for the fee to cover the real weight. The fee only
/// grows between attempts and converges within one or two in practice.
const MAX_FEE_ATTEMPTS: u32 = 8;

const TX_EXTRA_TAG_PUBKEY: u8 = 0x01;
const TX_EXTRA_NONCE: u8 = 0x02;
const TX_EXTRA_TAG_ADDITIONAL_PUBKEYS: u8 = 0x04;
const TX_EXTRA_NONCE_ENCRYPTED_PAYMENT_ID: u8 = 0x01;
/// Bytes of an encrypted payment id nonce field: tag, length, type, id.
const ENCRYPTED_PAYMENT_ID_EXTRA_SIZE: usize = 11;

/// Uniform integer in `[0, n)`, matching `crypto::rand_idx` (rejection sampled).
fn rand_idx<R: RngCore>(rng: &mut R, n: u64) -> u64 {
    if n <= 1 {
        return 0;
    }
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let value = rng.next_u64();
        if value < zone {
            return value % n;
        }
    }
}

fn builder_error(message: impl Into<String>) -> WalletError {
    WalletError::TxBuilder(message.into())
}

// -------------------------------------------------------------------------
// Gamma picker
// -------------------------------------------------------------------------

/// `gamma_picker` from `wallet2.cpp`.
#[derive(Debug, Clone)]
pub struct GammaPicker {
    rct_offsets: Vec<u64>,
    end: usize,
    num_rct_outputs: u64,
    average_output_time: f64,
    gamma: Gamma<f64>,
}

impl GammaPicker {
    /// Build a picker from cumulative per-block RingCT output counts, as
    /// returned by `get_rct_distribution` after its prefix sum.
    pub fn new(rct_offsets: Vec<u64>) -> Result<Self, WalletError> {
        Self::with_parameters(rct_offsets, GAMMA_SHAPE, GAMMA_SCALE)
    }

    /// Build a picker with an explicit gamma shape and scale.
    pub fn with_parameters(
        rct_offsets: Vec<u64>,
        shape: f64,
        scale: f64,
    ) -> Result<Self, WalletError> {
        let spendable_age = CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE.max(1) as usize;
        if rct_offsets.len() < spendable_age {
            return Err(builder_error("bad offset calculation"));
        }
        // A cumulative distribution never decreases. A daemon that sends a
        // decreasing one would otherwise make `pick` subtract offsets out of
        // order (`get_rct_distribution` prefix sums the daemon counts).
        if rct_offsets.windows(2).any(|pair| pair[1] < pair[0]) {
            return Err(builder_error("output distribution is not cumulative"));
        }
        let blocks_in_a_year = (86_400 * 365 / DIFFICULTY_TARGET_V2) as usize;
        let blocks_to_consider = rct_offsets.len().min(blocks_in_a_year);
        let last = rct_offsets.last().copied().unwrap_or(0);
        let window_start = if blocks_to_consider < rct_offsets.len() {
            rct_offsets[rct_offsets.len() - blocks_to_consider - 1]
        } else {
            0
        };
        let outputs_to_consider = last.saturating_sub(window_start);
        let end = rct_offsets.len() - (spendable_age - 1);
        let num_rct_outputs = rct_offsets[end - 1];
        if num_rct_outputs == 0 {
            return Err(builder_error("no rct outputs"));
        }
        // With no outputs in the last year (a quiet asset), the C++ quotient
        // is `+inf`, every age maps to index zero, and all decoys come from
        // the single newest block: a ring that singles out old real spends.
        // Average over the whole distribution instead; it is finite because
        // `last >= num_rct_outputs > 0`.
        let average_output_time = if outputs_to_consider == 0 {
            DIFFICULTY_TARGET_V2 as f64 * rct_offsets.len() as f64 / last as f64
        } else {
            DIFFICULTY_TARGET_V2 as f64 * blocks_to_consider as f64 / outputs_to_consider as f64
        };
        let gamma = Gamma::new(shape, scale)
            .map_err(|error| builder_error(format!("gamma distribution: {error}")))?;
        Ok(Self {
            rct_offsets,
            end,
            num_rct_outputs,
            average_output_time,
            gamma,
        })
    }

    /// Number of unlocked RingCT outputs available for selection.
    #[must_use]
    pub const fn num_rct_outputs(&self) -> u64 {
        self.num_rct_outputs
    }

    /// Highest cumulative output count reported by the daemon.
    #[must_use]
    pub fn total_outputs(&self) -> u64 {
        self.rct_offsets.last().copied().unwrap_or(0)
    }

    /// `gamma_picker::pick`. `None` is the C++ "bad pick" sentinel.
    pub fn pick<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Option<u64> {
        let mut x = self.gamma.sample(rng).exp();
        if x > DEFAULT_UNLOCK_TIME as f64 {
            x -= DEFAULT_UNLOCK_TIME as f64;
        } else {
            x = rand_idx(rng, RECENT_SPEND_WINDOW) as f64;
        }
        let output_index = output_index_from_age(x, self.average_output_time)?;
        if output_index >= self.num_rct_outputs {
            return None;
        }
        let output_index = self.num_rct_outputs - 1 - output_index;
        let window = &self.rct_offsets[..self.end];
        // `std::lower_bound(begin, end, output_index)`, exactly as in
        // `wallet2.cpp` (`gamma_picker::pick`). Using `upper_bound` here would
        // shift every pick by one block relative to C++ wallets and make
        // Rust-built rings distinguishable.
        let index = lower_bound(window, output_index);
        if index == self.end {
            return None;
        }
        let first_rct = if index == 0 {
            0
        } else {
            self.rct_offsets[index - 1]
        };
        let n_rct = self.rct_offsets[index] - first_rct;
        if n_rct == 0 {
            return None;
        }
        Some(first_rct + rand_idx(rng, n_rct))
    }
}

/// `std::lower_bound`: the first position whose value is not less than
/// `target`.
fn lower_bound(sorted: &[u64], target: u64) -> usize {
    sorted.partition_point(|value| *value < target)
}

/// The `ZEPH-SB-009` guard from `gamma_picker::pick`: convert an output age
/// to an index only when `age / average_output_time` is a finite value in
/// `[0, 2^64)`, otherwise report a bad pick.
///
/// Rust's saturating `as u64` has no undefined behavior, but it maps NaN to
/// zero, which would silently select the newest output instead of being
/// rejected like the patched C++ code does.
fn output_index_from_age(age: f64, average_output_time: f64) -> Option<u64> {
    if !average_output_time.is_finite() || average_output_time <= 0.0 {
        return None;
    }
    let index = age / average_output_time;
    if !index.is_finite() || index < 0.0 || index >= 18_446_744_073_709_551_616.0 {
        return None;
    }
    Some(index as u64)
}

// -------------------------------------------------------------------------
// Decoy selection
// -------------------------------------------------------------------------

/// One `/get_outs.bin` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingMember {
    /// Global output id, used in input key offsets.
    pub global_index: u64,
    /// One-time output public key.
    pub key: PublicKey,
    /// Pedersen commitment.
    pub commitment: PublicKey,
    /// Daemon-reported spendability.
    pub unlocked: bool,
}

/// The chain data `wallet2::get_outs` needs.
pub trait OutputSource {
    /// Cumulative per-block RingCT output counts for `asset`.
    fn rct_offsets(&mut self, asset: Asset) -> Result<Vec<u64>, WalletError>;
    /// Ring member data for asset-specific output indices, in request order.
    fn ring_members(
        &mut self,
        asset: Asset,
        asset_indices: &[u64],
    ) -> Result<Vec<RingMember>, WalletError>;
}

/// A complete ring: members sorted by global id, and the real position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ring {
    /// Ring members sorted by global output id.
    pub members: Vec<RingMember>,
    /// Index of the real output in `members`.
    pub real_index: usize,
}

impl Ring {
    /// Relative key offsets, matching `absolute_output_offsets_to_relative`.
    #[must_use]
    pub fn relative_offsets(&self) -> Vec<u64> {
        let mut previous = 0;
        self.members
            .iter()
            .map(|member| {
                let offset = member.global_index - previous;
                previous = member.global_index;
                offset
            })
            .collect()
    }

    /// `[key, commitment]` pairs for CLSAG.
    #[must_use]
    pub fn pairs(&self) -> Vec<[PublicKey; 2]> {
        self.members
            .iter()
            .map(|member| [member.key, member.commitment])
            .collect()
    }
}

/// The RingCT path of `wallet2::get_outs`.
#[derive(Debug, Clone, Copy)]
pub struct DecoySelector {
    ring_size: usize,
}

impl Default for DecoySelector {
    fn default() -> Self {
        Self::new(DEFAULT_RING_SIZE)
    }
}

impl DecoySelector {
    /// Create a selector for a ring size (16 on Zephyr).
    #[must_use]
    pub const fn new(ring_size: usize) -> Self {
        Self { ring_size }
    }

    /// Outputs requested per input: `(fake + 1) * 1.5 + 1`, plus the extra
    /// window for locked coinbase outputs.
    #[must_use]
    pub fn requested_outputs_count(&self) -> usize {
        let base = (self.ring_size as f64 * 1.5 + 1.0) as usize;
        base + (CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW - CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE) as usize
    }

    /// Select a ring for `real`.
    pub fn select<S: OutputSource, R: RngCore + CryptoRng>(
        &self,
        source: &mut S,
        picker: &GammaPicker,
        real: &OwnedOutput,
        rng: &mut R,
    ) -> Result<Ring, WalletError> {
        if self.ring_size == 0 || self.ring_size > usize::from(u8::MAX) {
            return Err(builder_error("invalid ring size"));
        }
        let num_outs = picker.num_rct_outputs();
        if picker.total_outputs() <= real.asset_output_index {
            return Err(builder_error(
                "daemon reports suspicious number of rct outputs",
            ));
        }
        let requested = self.requested_outputs_count();
        let mut secret_order = Vec::with_capacity(requested);
        let mut seen = HashSet::with_capacity(requested);
        seen.insert(real.asset_output_index);
        secret_order.push(real.asset_output_index);
        let mut attempts = 0_u32;
        while secret_order.len() < requested {
            if seen.len() as u64 >= num_outs {
                break;
            }
            let pick = loop {
                attempts += 1;
                if attempts > 10_000_000 {
                    return Err(builder_error("gamma picker exhausted"));
                }
                if let Some(index) = picker.pick(rng) {
                    if index < num_outs {
                        break index;
                    }
                }
            };
            if seen.insert(pick) {
                secret_order.push(pick);
            }
        }
        while secret_order.len() < requested {
            secret_order.push(0);
        }
        // The daemon sees the request sorted so it cannot tell the real one.
        let mut request = secret_order.clone();
        request.sort_unstable();
        let members = source.ring_members(real.asset, &request)?;
        if members.len() != request.len() {
            return Err(builder_error("daemon returned a short output list"));
        }
        // Asset-specific indices and global ids are both assigned in chain
        // order, so the daemon's global ids must rise exactly as the sorted
        // request does. A daemon that answers decoy slots with outputs of
        // its own choosing (to fill the ring with outputs it can trace)
        // breaks that order and is refused.
        for (pair, ids) in request.windows(2).zip(members.windows(2)) {
            let consistent = match pair[0].cmp(&pair[1]) {
                std::cmp::Ordering::Less => ids[0].global_index < ids[1].global_index,
                std::cmp::Ordering::Equal => ids[0].global_index == ids[1].global_index,
                std::cmp::Ordering::Greater => false,
            };
            if !consistent {
                return Err(builder_error(
                    "daemon returned output ids out of order for the requested indices",
                ));
            }
        }

        let real_commitment = CommitmentOpening::new(real.mask.clone(), real.amount).commitment();
        let real_found = members.iter().any(|member| {
            member.global_index == real.global_output_index
                && member.key == real.public_key
                && member.commitment == real_commitment
                && member.unlocked
        });
        if !real_found {
            return Err(builder_error(
                "daemon response did not include the requested real output",
            ));
        }

        let mut ring = vec![RingMember {
            global_index: real.global_output_index,
            key: real.public_key,
            commitment: real_commitment,
            unlocked: true,
        }];
        for pick in &secret_order {
            if ring.len() >= self.ring_size {
                break;
            }
            let Some(position) = request.iter().position(|index| index == pick) else {
                return Err(builder_error("picked output was not requested"));
            };
            let member = members[position];
            // Ring members are identified by their global index. A daemon
            // that returns two different keys for one index must not get a
            // duplicate index into the ring (a zero relative offset).
            if !member.unlocked
                || member.global_index == real.global_output_index
                || ring
                    .iter()
                    .any(|existing| existing.global_index == member.global_index)
                || !is_in_main_subgroup(&member.key)
                || !is_in_main_subgroup(&member.commitment)
            {
                continue;
            }
            ring.push(member);
        }
        if ring.len() < self.ring_size {
            return Err(builder_error(format!(
                "not enough outputs to mix: found {} of {}",
                ring.len(),
                self.ring_size
            )));
        }
        ring.sort_by_key(|member| member.global_index);
        let real_index = ring
            .iter()
            .position(|member| member.global_index == real.global_output_index)
            .ok_or_else(|| builder_error("real output missing from ring"))?;
        Ok(Ring {
            members: ring,
            real_index,
        })
    }
}

// -------------------------------------------------------------------------
// Fees and weight
// -------------------------------------------------------------------------

/// `estimate_rct_tx_size` with Bulletproof+, CLSAG, and view tags enabled.
#[must_use]
pub fn estimate_rct_tx_size(
    n_inputs: usize,
    ring_size: usize,
    n_outputs: usize,
    extra_size: usize,
) -> u64 {
    let mixin = ring_size.saturating_sub(1);
    let mut size = 1 + 6;
    size += n_inputs * (1 + 6 + (mixin + 1) * 2 + 32 + 4);
    size += n_outputs * (6 + 32 + 4);
    size += extra_size;
    size += 1;
    let mut log_padded_outputs = 0;
    while (1 << log_padded_outputs) < n_outputs {
        log_padded_outputs += 1;
    }
    size += (2 * (6 + log_padded_outputs) + 6) * 32 + 3;
    size += n_inputs * (32 * (mixin + 1) + 64);
    size += n_outputs;
    size += 32 * n_inputs;
    size += 8 * n_outputs;
    size += 32 * n_outputs;
    size += 4;
    size as u64
}

/// `estimate_tx_weight`: the size estimate plus the Bulletproof+ clawback.
#[must_use]
pub fn estimate_tx_weight(
    n_inputs: usize,
    ring_size: usize,
    n_outputs: usize,
    extra_size: usize,
) -> u64 {
    let mut size = estimate_rct_tx_size(n_inputs, ring_size, n_outputs, extra_size);
    if n_outputs > 2 {
        let bp_base: u64 = (32 * (6 + 7 * 2)) / 2;
        let mut log_padded_outputs = 2;
        while (1_u64 << log_padded_outputs) < n_outputs as u64 {
            log_padded_outputs += 1;
        }
        let nlr = 2 * (6 + log_padded_outputs);
        let bp_size = 32 * (6 + nlr);
        let bp_clawback = (bp_base * (1_u64 << log_padded_outputs) - bp_size) * 4 / 5;
        size += bp_clawback;
    }
    size
}

/// `calculate_fee_from_weight`: weight times fee per byte, rounded up to the
/// quantization mask.
#[must_use]
pub fn calculate_fee_from_weight(base_fee: u64, weight: u64, quantization_mask: u64) -> u64 {
    let mask = quantization_mask.max(1);
    let fee = weight.saturating_mul(base_fee);
    fee.saturating_add(mask - 1) / mask * mask
}

/// `get_transaction_weight`: blob size plus `get_transaction_weight_clawback`.
#[must_use]
pub fn transaction_weight(tx: &Transaction, blob_size: usize) -> u64 {
    let blob_size = blob_size as u64;
    if tx.prefix.version < 2 || tx.rct_type() != Some(RctType::BulletproofPlus.as_u8()) {
        return blob_size;
    }
    let Ok(rct) = tx.rct() else {
        return blob_size;
    };
    let RctSigPrunable::BulletproofPlus {
        bulletproofs_plus, ..
    } = &rct.prunable
    else {
        return blob_size;
    };
    let n_padded_outputs: u64 = bulletproofs_plus
        .iter()
        .filter_map(|proof| proof.validate().ok())
        .map(|capacity| capacity as u64)
        .sum();
    if n_padded_outputs <= 2 {
        return blob_size;
    }
    let bp_base: u64 = (32 * (6 + 7 * 2)) / 2;
    let mut nlr = 0;
    while (1_u64 << nlr) < n_padded_outputs {
        nlr += 1;
    }
    nlr += 6;
    let bp_size = 32 * (6 + 2 * nlr);
    blob_size + (bp_base * n_padded_outputs).saturating_sub(bp_size) * 4 / 5
}

/// Daemon fee parameters for one priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeParams {
    /// Fee per byte of weight (`get_fee_estimate` `fees[priority - 1]`).
    pub base_fee: u64,
    /// Fee quantization mask.
    pub quantization_mask: u64,
}

impl Default for FeeParams {
    fn default() -> Self {
        Self {
            base_fee: FEE_PER_BYTE,
            quantization_mask: 1,
        }
    }
}

// -------------------------------------------------------------------------
// Construction
// -------------------------------------------------------------------------

/// A payment destination. `amount` is denominated in the source asset, as
/// `tx_destination_entry::amount`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// Recipient address.
    pub address: Address,
    /// Amount in source asset atomic units.
    pub amount: u64,
}

/// A selected owned output with its spend secret and ring.
#[derive(Clone)]
pub struct InputSource {
    /// The owned output being spent.
    pub output: OwnedOutput,
    /// One-time secret key `x` with `P = xG`.
    pub one_time_secret: SecretKey,
    /// Key image `x * Hp(P)`.
    pub key_image: KeyImage,
    /// Ring including the real output.
    pub ring: Ring,
}

impl core::fmt::Debug for InputSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InputSource")
            .field("output", &self.output.tx_hash)
            .field("key_image", &self.key_image)
            .finish_non_exhaustive()
    }
}

/// Oracle context required by conversions.
#[derive(Debug, Clone)]
pub struct ConversionContext {
    /// Pricing record at `pricing_record_height`.
    pub pricing_record: PricingRecord,
    /// `get_blockchain_current_height() - 1`, recorded in the prefix.
    pub pricing_record_height: u64,
    /// Circulating supply, for `reserve_ratio_satisfied`. Skipped when `None`.
    pub supply: Option<CirculatingSupply>,
    /// Pricing record history for the moving-average reserve ratio.
    pub history: Vec<PricingRecord>,
}

impl ConversionContext {
    /// Check the oracle signatures of the pricing record and the history
    /// against the pinned oracle key, before any conversion amount is
    /// computed (`Z4`). See [`verify_pricing_record`] and
    /// [`verify_pricing_history`].
    pub fn verify_oracle(
        &self,
        hf_version: u8,
        oracle_public_key: &str,
    ) -> Result<(), WalletError> {
        verify_pricing_record(&self.pricing_record, hf_version, oracle_public_key)?;
        verify_pricing_history(&self.history, hf_version, oracle_public_key)
    }
}

/// Verify a pricing record supplied by an untrusted daemon (`Z4`).
///
/// The rules follow `pricing_record::valid` for the signature: before the
/// Djed hard fork a block carries no pricing record, so a non-empty one is
/// forged; an empty record (an oracle outage) carries no signature and no
/// rates, and the builder then refuses the conversion; every other record
/// must verify against `oracle_public_key` with the canonical message of
/// `hf_version`.
///
/// Limits, inherited from the C++ signing payload: from HF5 on the oracle
/// signs only `spot` and `timestamp`. The moving averages, the stable and
/// reserve rates, the ratios, and the yield price are derived by consensus
/// from chain state and carry no signature, so a hostile daemon can still
/// lie about them. A valid signature also does not bind the record to a
/// height. Consensus checks the minted amount of every conversion against
/// the record stored at `pricing_record_height`, so a transaction built from
/// spoofed derived rates is rejected by honest nodes rather than settled.
pub fn verify_pricing_record(
    record: &PricingRecord,
    hf_version: u8,
    oracle_public_key: &str,
) -> Result<(), WalletError> {
    if record.is_empty() {
        return Ok(());
    }
    if hf_version < HF_VERSION_DJED {
        return Err(WalletError::UntrustedPricingRecord(format!(
            "a pricing record is not allowed before hard fork {HF_VERSION_DJED}"
        )));
    }
    record
        .verify_signature(oracle_public_key, hf_version)
        .map_err(|error| {
            WalletError::UntrustedPricingRecord(format!("oracle signature is invalid: {error}"))
        })
}

/// Verify every record of a daemon supplied pricing history (`Z4`).
///
/// History entries come from earlier blocks, which may predate the current
/// hard fork and use an older canonical message, so a non-empty entry must
/// verify under one of the Djed era versions up to `hf_version`.
pub fn verify_pricing_history(
    history: &[PricingRecord],
    hf_version: u8,
    oracle_public_key: &str,
) -> Result<(), WalletError> {
    for (index, record) in history.iter().enumerate() {
        if record.is_empty() {
            continue;
        }
        let verified = (HF_VERSION_DJED..=hf_version)
            .rev()
            .any(|version| record.verify_signature(oracle_public_key, version).is_ok());
        if !verified {
            return Err(WalletError::UntrustedPricingRecord(format!(
                "pricing record history entry {index} has an invalid oracle signature"
            )));
        }
    }
    Ok(())
}

/// Everything `construct_tx_with_tx_key` takes.
#[derive(Debug, Clone)]
pub struct BuildRequest {
    /// Network for address checks.
    pub network: Network,
    /// Current hard fork version.
    pub hf_version: u8,
    /// Asset spent by every input.
    pub source_asset: Asset,
    /// Asset received by the destinations.
    pub destination_asset: Asset,
    /// Destinations, excluding change.
    pub destinations: Vec<Destination>,
    /// Change address (`get_subaddress({account, 0})`).
    pub change_address: Address,
    /// Sender view secret, used for the change derivation `a * R`.
    pub sender_view_secret: SecretKey,
    /// Inputs with rings.
    pub inputs: Vec<InputSource>,
    /// Fee in source asset atomic units.
    pub fee: u64,
    /// Transaction unlock time.
    pub unlock_time: u64,
    /// Conversion oracle context, required when the assets differ.
    pub conversion: Option<ConversionContext>,
}

/// A signed, self-verified transaction and its wallet bookkeeping.
#[derive(Debug, Clone)]
pub struct BuiltTransaction {
    /// The transaction.
    pub tx: Transaction,
    /// Transaction id.
    pub tx_hash: Hash,
    /// Primary transaction secret key.
    pub tx_key: SecretKey,
    /// Additional per-output secret keys, if any.
    pub additional_tx_keys: Vec<SecretKey>,
    /// Fee in source asset units.
    pub fee: u64,
    /// Sum of destination amounts in source asset units.
    pub amount: u64,
    /// Per destination amounts in source units.
    pub amounts_by_dest: Vec<u64>,
    /// Minted destination amount for conversions.
    pub amount_minted: u64,
    /// Change returned to the wallet.
    pub change: u64,
    /// `get_transaction_weight`.
    pub weight: u64,
    /// Key images spent, in input order.
    pub spent_key_images: Vec<KeyImage>,
    /// Rings, in input order, for verification.
    pub rings: Vec<Vec<[PublicKey; 2]>>,
    /// Conversion rate used, if any.
    pub conversion_rate: Option<u64>,
    /// Source asset.
    pub source_asset: Asset,
    /// Destination asset.
    pub destination_asset: Asset,
    /// Encoded destination addresses and amounts.
    pub destinations: Vec<(String, u64)>,
}

impl BuiltTransaction {
    /// Serialized transaction blob.
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        self.tx.to_bytes()
    }

    /// All transaction secret keys, primary first.
    #[must_use]
    pub fn all_tx_keys(&self) -> Vec<SecretKey> {
        let mut keys = vec![self.tx_key.clone()];
        keys.extend(self.additional_tx_keys.iter().cloned());
        keys
    }

    /// Re-run the consensus verifier on this transaction.
    pub fn verify(&self) -> Result<(), WalletError> {
        verify_transaction(&self.tx, &self.rings, self.conversion_rate)
    }
}

/// Run `verRctSemanticsSimple2` and `verRctNonSemanticsSimple` on a
/// transaction whose rings are known.
pub fn verify_transaction(
    tx: &Transaction,
    rings: &[Vec<[PublicKey; 2]>],
    rate: Option<u64>,
) -> Result<(), WalletError> {
    let rct = tx
        .rct()
        .map_err(|error| builder_error(format!("rct decode: {error:?}")))?;
    ringct::verify_semantics(tx, &rct, rate).map_err(|error| builder_error(error.to_string()))?;
    ringct::verify_clsags(tx, &rct, rings).map_err(|error| builder_error(error.to_string()))
}

#[derive(Debug, Clone)]
struct DstEntry {
    address: Address,
    amount: u64,
    dest_amount: u64,
    asset: Asset,
}

impl DstEntry {
    fn is_subaddress(&self) -> bool {
        self.address.kind == AddressKind::Subaddress
    }
}

fn same_address(left: &Address, right: &Address) -> bool {
    left.spend == right.spend && left.view == right.view
}

fn random_address(network: Network) -> Address {
    Address {
        network,
        kind: AddressKind::Standard,
        spend: public_key_from_secret(&random_secret_key()),
        view: public_key_from_secret(&random_secret_key()),
        payment_id: None,
    }
}

/// `get_destination_view_key_pub`. `None` is the C++ `null_pkey`.
fn destination_view_key(dsts: &[DstEntry], change: &Address) -> Option<PublicKey> {
    let mut found: Option<&Address> = None;
    for entry in dsts {
        if entry.amount == 0 || same_address(&entry.address, change) {
            continue;
        }
        if let Some(seen) = found {
            if same_address(seen, &entry.address) {
                continue;
            }
            return None;
        }
        found = Some(&entry.address);
    }
    let view = found.map_or(change.view, |address| address.view);
    (view != PublicKey::default()).then_some(view)
}

/// `classify_addresses`: (standard count, subaddress count, single subaddress).
fn classify(dsts: &[DstEntry], change: &Address) -> (usize, usize, Option<Address>) {
    let mut unique: Vec<&Address> = Vec::new();
    let (mut standard, mut sub) = (0, 0);
    let mut single = None;
    for entry in dsts {
        if same_address(&entry.address, change) {
            continue;
        }
        if unique.iter().any(|seen| same_address(seen, &entry.address)) {
            continue;
        }
        unique.push(&entry.address);
        if entry.is_subaddress() {
            sub += 1;
            single = Some(entry.address);
        } else {
            standard += 1;
        }
    }
    (standard, sub, single)
}

fn write_varint(out: &mut Vec<u8>, value: u64) {
    let mut w = Writer::new();
    w.write_varint(value);
    out.extend_from_slice(w.as_slice());
}

/// `construct_tx_with_tx_key` followed by `genRctSimple`.
#[allow(clippy::too_many_lines)]
pub fn construct_transaction<R: RngCore + CryptoRng>(
    request: BuildRequest,
    rng: &mut R,
) -> Result<BuiltTransaction, WalletError> {
    let BuildRequest {
        network,
        hf_version,
        source_asset,
        destination_asset,
        destinations,
        change_address,
        sender_view_secret,
        mut inputs,
        fee,
        unlock_time,
        conversion,
    } = request;
    if inputs.is_empty() {
        return Err(builder_error("empty sources"));
    }
    if destinations.is_empty() {
        return Err(builder_error("no destinations"));
    }
    if inputs
        .iter()
        .any(|input| input.output.asset != source_asset)
    {
        return Err(builder_error("input asset differs from the source asset"));
    }
    for input in &inputs {
        let image = generate_key_image(&input.output.public_key, &input.one_time_secret)
            .map_err(|_| builder_error("invalid output key"))?;
        if image != input.key_image
            || public_key_from_secret(&input.one_time_secret) != input.output.public_key
        {
            return Err(builder_error(
                "derived public key mismatch with output public key",
            ));
        }
    }

    // Conversion type and rate.
    let tx_type = if source_asset == destination_asset {
        None
    } else {
        Some(
            TransactionType::from_asset_pair(source_asset, destination_asset)
                .ok_or_else(|| builder_error("invalid tx type"))?,
        )
    };
    let rate = match (tx_type, &conversion) {
        (None, _) => None,
        (Some(_), None) => return Err(builder_error("conversion requires a pricing record")),
        (Some(tx_type), Some(context)) => {
            if destinations.len() > 1 {
                return Err(builder_error(
                    "cant specify more than 1 destination with conversions.",
                ));
            }
            if context.pricing_record.has_missing_rates(hf_version) {
                return Err(builder_error("pricing record is missing rates"));
            }
            Some(
                conversion_rate(tx_type, &context.pricing_record, hf_version)
                    .ok_or_else(|| builder_error("pricing record has no rate"))?,
            )
        }
    };

    let mut dsts = Vec::with_capacity(destinations.len() + 3);
    let mut needed_money = 0_u64;
    let mut amounts_by_dest = Vec::with_capacity(destinations.len());
    for destination in &destinations {
        if destination.amount == 0 {
            return Err(builder_error("zero amount"));
        }
        if destination.address.network != network {
            return Err(builder_error("destination address is for another network"));
        }
        let dest_amount = match (tx_type, &conversion) {
            (Some(tx_type), Some(context)) => {
                if destination.amount % CONVERSION_AMOUNT_QUANTUM != 0 {
                    return Err(builder_error(
                        "Mint/redeem TX amounts permit at most 4 decimal places",
                    ));
                }
                let minted = converted_amount(
                    tx_type,
                    destination.amount,
                    &context.pricing_record,
                    hf_version,
                );
                if minted == 0 {
                    return Err(builder_error("Failed to convert needed_money"));
                }
                minted
            }
            _ => destination.amount,
        };
        needed_money = needed_money
            .checked_add(destination.amount)
            .ok_or_else(|| builder_error("tx sum overflow"))?;
        amounts_by_dest.push(destination.amount);
        dsts.push(DstEntry {
            address: destination.address,
            amount: destination.amount,
            dest_amount,
            asset: destination_asset,
        });
    }

    // reserve_ratio_satisfied for the four Djed conversions.
    if let (Some(tx_type), Some(context)) = (tx_type, &conversion) {
        if let Some(supply) = &context.supply {
            let burnt = i128::from(dsts[0].amount);
            let minted = i128::from(dsts[0].dest_amount);
            let (zeph, stables, reserves) = match tx_type {
                TransactionType::MintStable => (burnt, minted, 0),
                TransactionType::RedeemStable => (-minted, -burnt, 0),
                TransactionType::MintReserve => (burnt, 0, minted),
                TransactionType::RedeemReserve => (-minted, 0, -burnt),
                TransactionType::MintYield | TransactionType::RedeemYield => (0, 0, 0),
            };
            reserve_ratio_satisfied(
                supply,
                &context.history,
                &context.pricing_record,
                tx_type,
                zeph,
                stables,
                reserves,
                hf_version,
            )
            .map_err(|error| builder_error(format!("reserve ratio not satisfied: {error}")))?;
        }
    }

    let found_money = inputs
        .iter()
        .try_fold(0_u64, |sum, input| sum.checked_add(input.output.amount))
        .ok_or_else(|| builder_error("input sum overflow"))?;
    let total_needed = needed_money
        .checked_add(fee)
        .ok_or_else(|| builder_error("tx sum overflow"))?;
    if found_money < total_needed {
        return Err(builder_error(format!(
            "not enough money: found {found_money}, need {total_needed}"
        )));
    }
    let change = found_money - total_needed;

    // Change and dummy outputs, as in transfer_selected_rct. The effective
    // `change_addr` handed to construct_tx is the dummy address for a zero
    // change single-destination transfer, and a null address otherwise.
    let effective_change = if change == 0 {
        if dsts.len() == 1 {
            let dummy = random_address(network);
            dsts.push(DstEntry {
                address: dummy,
                amount: 0,
                dest_amount: 0,
                asset: source_asset,
            });
            dummy
        } else {
            Address {
                network,
                kind: AddressKind::Standard,
                spend: PublicKey::default(),
                view: PublicKey::default(),
                payment_id: None,
            }
        }
    } else {
        dsts.push(DstEntry {
            address: change_address,
            amount: change,
            dest_amount: change,
            asset: source_asset,
        });
        change_address
    };
    if tx_type.is_some() {
        for asset in [source_asset, destination_asset] {
            dsts.push(DstEntry {
                address: random_address(network),
                amount: 0,
                dest_amount: 0,
                asset,
            });
        }
    }
    if dsts.len() > BULLETPROOF_PLUS_MAX_OUTPUTS {
        return Err(builder_error("too many outputs for one Bulletproof+"));
    }

    let tx_key = random_secret_key();

    // Payment id: an integrated destination's id, or a dummy short id when
    // there are at most two outputs.
    let integrated: Vec<[u8; 8]> = destinations
        .iter()
        .filter_map(|destination| destination.address.payment_id)
        .collect();
    if integrated.len() > 1 {
        return Err(builder_error(
            "a single payment id is allowed per transaction",
        ));
    }
    let payment_id = match integrated.first() {
        Some(id) => Some(*id),
        None if dsts.len() <= 2 => Some([0_u8; 8]),
        None => None,
    };
    let encrypted_payment_id =
        match payment_id {
            Some(id) => match destination_view_key(&dsts, &effective_change) {
                Some(view) => Some(
                    encrypt_payment_id(id, &view, &tx_key)
                        .map_err(|_| builder_error("failed to encrypt payment id"))?,
                ),
                None if integrated.is_empty() => None,
                None => return Err(builder_error(
                    "destinations have to have exactly one output to support encrypted payment ids",
                )),
            },
            None => None,
        };

    // shuffle_outs
    for index in (1..dsts.len()).rev() {
        let other = rand_idx(rng, index as u64 + 1) as usize;
        dsts.swap(index, other);
    }

    // Sort inputs by key image, descending memcmp order.
    inputs.sort_by_key(|input| std::cmp::Reverse(input.key_image.0));

    let (num_standard, num_sub, single_sub) = classify(&dsts, &effective_change);
    let txkey_pub = match (num_standard, num_sub, single_sub) {
        (0, 1, Some(address)) => scalar_mult_key(&address.spend, &tx_key)
            .map_err(|_| builder_error("invalid subaddress key"))?,
        _ => public_key_from_secret(&tx_key),
    };
    let need_additional = num_sub > 0 && (num_standard > 0 || num_sub > 1);
    let additional_tx_keys: Vec<SecretKey> = if need_additional {
        (0..dsts.len()).map(|_| random_secret_key()).collect()
    } else {
        Vec::new()
    };

    // generate_output_ephemeral_keys for every destination.
    let mut vout = Vec::with_capacity(dsts.len());
    let mut additional_tx_public_keys = Vec::with_capacity(additional_tx_keys.len());
    let mut amount_keys = Vec::with_capacity(dsts.len());
    let (mut amount_burnt, mut amount_minted) = (0_u64, 0_u64);
    let mut summary_outs_money = 0_u64;
    for (index, entry) in dsts.iter().enumerate() {
        let output_index = index as u64;
        let additional = additional_tx_keys.get(index);
        if let Some(key) = additional {
            let public = if entry.is_subaddress() {
                scalar_mult_key(&entry.address.spend, key)
                    .map_err(|_| builder_error("invalid subaddress key"))?
            } else {
                public_key_from_secret(key)
            };
            additional_tx_public_keys.push(public);
        }
        let derivation = if same_address(&entry.address, &effective_change) {
            // Sending change to yourself: derivation = a * R.
            key_derivation(&txkey_pub, &sender_view_secret)
        } else {
            let secret = match additional {
                Some(key) if entry.is_subaddress() => key,
                _ => &tx_key,
            };
            key_derivation(&entry.address.view, secret)
        }
        .map_err(|_| builder_error("failed to generate key derivation"))?;
        amount_keys.push(derivation_to_secret_key(&derivation, output_index));
        let view_tag = derive_view_tag(&derivation, output_index);
        let key = derive_public_key(&derivation, output_index, &entry.address.spend)
            .map_err(|_| builder_error("failed to derive output key"))?;
        vout.push(TxOut {
            amount: 0,
            target: TxOutTarget::TaggedKey {
                key: key.0,
                asset_type: entry.asset.ticker().as_bytes().to_vec(),
                view_tag: view_tag.0,
            },
        });
        summary_outs_money = summary_outs_money
            .checked_add(entry.amount)
            .ok_or_else(|| builder_error("output sum overflow"))?;
        if tx_type.is_some() && entry.asset == destination_asset {
            amount_minted += entry.dest_amount;
            amount_burnt += entry.amount;
        }
    }

    // tx.extra after sort_tx_extra: pubkey, additional pubkeys, nonce.
    let mut extra = Vec::with_capacity(
        33 + 2 + 32 * additional_tx_public_keys.len() + ENCRYPTED_PAYMENT_ID_EXTRA_SIZE,
    );
    extra.push(TX_EXTRA_TAG_PUBKEY);
    extra.extend_from_slice(&txkey_pub.0);
    if need_additional {
        extra.push(TX_EXTRA_TAG_ADDITIONAL_PUBKEYS);
        write_varint(&mut extra, additional_tx_public_keys.len() as u64);
        for key in &additional_tx_public_keys {
            extra.extend_from_slice(&key.0);
        }
    }
    if let Some(id) = encrypted_payment_id {
        extra.push(TX_EXTRA_NONCE);
        extra.push(9);
        extra.push(TX_EXTRA_NONCE_ENCRYPTED_PAYMENT_ID);
        extra.extend_from_slice(&id);
    }
    if extra.len() > MAX_TX_EXTRA_SIZE {
        return Err(builder_error("TX extra size is greater than max allowed"));
    }

    let source_tag = source_asset.ticker().as_bytes().to_vec();
    let vin = inputs
        .iter()
        .map(|input| TxIn::Key {
            amount: 0,
            asset_type: source_tag.clone(),
            key_offsets: input.ring.relative_offsets(),
            k_image: input.key_image.0,
        })
        .collect();
    let prefix = TransactionPrefix {
        version: if hf_version >= HF_VERSION_DJED { 3 } else { 2 },
        unlock_time,
        vin,
        vout,
        extra,
        pricing_record_height: conversion
            .as_ref()
            .filter(|_| tx_type.is_some())
            .map_or(0, |context| context.pricing_record_height),
        amount_burnt,
        amount_minted,
    };
    let prefix_hash = prefix.hash();

    // genRctSimple: masks from genCommitmentMask(amount_key), one padded
    // aggregate proof, compact ECDH amounts.
    let openings: Vec<CommitmentOpening> = dsts
        .iter()
        .zip(&amount_keys)
        .map(|(entry, key)| CommitmentOpening::new(commitment_mask(key), entry.dest_amount))
        .collect();
    let proof = prove_plus(&openings).map_err(|error| builder_error(error.to_string()))?;
    let out_pk: Vec<[u8; 32]> = openings
        .iter()
        .map(|opening| opening.commitment().0)
        .collect();
    let ecdh_info = dsts
        .iter()
        .zip(&amount_keys)
        .map(|(entry, key)| {
            let mut amount = [0_u8; 32];
            amount[..8].copy_from_slice(&encode_ecdh_v2(entry.dest_amount, key));
            EcdhInfo {
                mask: [0_u8; 32],
                amount,
            }
        })
        .collect();
    // Destination masks are scaled by COIN / rate so the pseudo outputs,
    // which commit to source asset amounts, balance in verRctSemanticsSimple2.
    let scaled: Vec<SecretKey> = dsts
        .iter()
        .zip(&openings)
        .map(|(entry, opening)| {
            if tx_type.is_some() && entry.asset == destination_asset {
                scaled_output_mask(&opening.mask, rate)
            } else {
                opening.mask.clone()
            }
        })
        .collect();
    let sum_out = sum_secret_keys(scaled.iter());
    let mask_sums = tx_type.map(|_| {
        let change_masks = sum_secret_keys(
            dsts.iter()
                .zip(&openings)
                .filter(|(entry, _)| entry.asset == source_asset)
                .map(|(_, opening)| &opening.mask),
        );
        [sum_out.0, change_masks.0]
    });
    let rct_fee = found_money - summary_outs_money;
    let base = RctSigBase {
        rct_type: RctType::BulletproofPlus,
        fee: rct_fee,
        pseudo_outs: Vec::new(),
        ecdh_info,
        out_pk,
        mask_sums,
    };

    let mut signing_inputs = Vec::with_capacity(inputs.len());
    for input in &inputs {
        let decoys = build_decoys(
            input.ring.relative_offsets(),
            u8::try_from(input.ring.real_index).map_err(|_| builder_error("ring too large"))?,
            &input.ring.pairs(),
        )
        .map_err(|error| builder_error(format!("decoys: {error}")))?;
        let opening = CommitmentOpening::new(input.output.mask.clone(), input.output.amount);
        signing_inputs.push(
            ClsagSigningInput::from_decoys(input.one_time_secret.clone(), decoys, &opening)
                .map_err(|error| builder_error(format!("clsag context: {error}")))?,
        );
    }
    let rct = ringct::sign(
        &prefix_hash,
        base,
        wire_proof(&proof),
        signing_inputs,
        &sum_out,
    )
    .map_err(|error| builder_error(error.to_string()))?;
    let tx = Transaction::from_rct(prefix, &rct)
        .map_err(|error| builder_error(format!("rct encode: {error:?}")))?;
    let blob_len = tx.to_bytes().len();
    let rings: Vec<Vec<[PublicKey; 2]>> = inputs.iter().map(|input| input.ring.pairs()).collect();
    verify_transaction(&tx, &rings, rate)?;

    Ok(BuiltTransaction {
        tx_hash: Hash(tx.hash()),
        weight: transaction_weight(&tx, blob_len),
        tx,
        tx_key,
        additional_tx_keys,
        fee: rct_fee,
        amount: needed_money,
        amounts_by_dest,
        amount_minted,
        change,
        spent_key_images: inputs.iter().map(|input| input.key_image).collect(),
        rings,
        conversion_rate: rate,
        source_asset,
        destination_asset,
        destinations: destinations
            .iter()
            .map(|destination| (destination.address.encode(), destination.amount))
            .collect(),
    })
}

// -------------------------------------------------------------------------
// Planner
// -------------------------------------------------------------------------

/// Parameters shared by `transfer`, `transfer_split`, and `sweep_all`.
#[derive(Debug, Clone)]
pub struct TransferRequest {
    /// Asset spent.
    pub source_asset: Asset,
    /// Asset received.
    pub destination_asset: Asset,
    /// Destinations in source units. Ignored by sweeps.
    pub destinations: Vec<Destination>,
    /// Subaddress account to spend from.
    pub account: u32,
    /// Restrict inputs to these minor indices. Empty means all.
    pub subaddr_indices: Vec<u32>,
    /// Daemon fee parameters for the chosen priority.
    pub fee: FeeParams,
    /// Transaction unlock time.
    pub unlock_time: u64,
    /// Ring size (16).
    pub ring_size: usize,
    /// `get_blockchain_current_height()`.
    pub blockchain_height: u64,
    /// Daemon adjusted time for timestamp locks.
    pub adjusted_time: u64,
    /// Current hard fork.
    pub hf_version: u8,
    /// Conversion oracle context.
    pub conversion: Option<ConversionContext>,
}

/// The `wallet2` transaction planner bound to a wallet's keys and ledger.
pub struct TxBuilder<'a> {
    scanner: &'a WalletScanner,
    tracker: &'a BalanceTracker,
}

impl<'a> TxBuilder<'a> {
    /// Bind a planner to a spend-capable scanner and its ledger.
    pub fn new(
        scanner: &'a WalletScanner,
        tracker: &'a BalanceTracker,
    ) -> Result<Self, WalletError> {
        if scanner.is_view_only() {
            return Err(WalletError::ViewOnlyWallet);
        }
        Ok(Self { scanner, tracker })
    }

    fn candidates(
        &self,
        request: &TransferRequest,
        exclude: &HashSet<KeyImage>,
    ) -> Vec<OwnedOutput> {
        self.tracker
            .spendable_outputs(
                request.source_asset,
                request.blockchain_height,
                request.adjusted_time,
            )
            .into_iter()
            .filter(|output| {
                let (major, minor) = output.subaddress.unwrap_or((0, 0));
                major == request.account
                    && (request.subaddr_indices.is_empty()
                        || request.subaddr_indices.contains(&minor))
                    && output
                        .key_image
                        .is_some_and(|image| !exclude.contains(&image))
            })
            .cloned()
            .collect()
    }

    fn change_address(&self, account: u32) -> Result<Address, WalletError> {
        let primary = self.scanner.primary_address();
        if account == 0 {
            return Ok(primary);
        }
        let (spend, view) = self.scanner.subaddress_keys(account, 0)?;
        Ok(Address {
            network: primary.network,
            kind: AddressKind::Subaddress,
            spend,
            view,
            payment_id: None,
        })
    }

    fn estimate_fee(
        request: &TransferRequest,
        inputs: usize,
        outputs: usize,
        extra: usize,
    ) -> Result<u64, WalletError> {
        let weight = estimate_tx_weight(inputs, request.ring_size, outputs, extra);
        let fee =
            calculate_fee_from_weight(request.fee.base_fee, weight, request.fee.quantization_mask);
        Self::convert_fee(request, fee)
    }

    /// Conversions pay the fee in the source asset equivalent
    /// (`get_fee_in_asset_equivalent`). Same-asset transfers, including
    /// `ZSD`, `ZRS`, and `ZYS` transfers and every `sweep_all`, pay the ZPH
    /// denominated number in the transferred asset, exactly like wallet2
    /// (`source_asset != dest_asset` guards every conversion call in
    /// `create_transactions_2` and `create_transactions_from`).
    ///
    /// That is also what the C++ daemon checks: for a transfer `tvc.pr` stays
    /// empty, so `has_missing_rates` holds and `get_fee_in_zeph_equivalent`
    /// returns the fee unchanged before `Blockchain::check_fee` compares it
    /// with the ZPH-denominated minimum. Converting a same-asset fee would be
    /// rejected as "fee too low" whenever the asset is worth more than ZPH.
    fn convert_fee(request: &TransferRequest, fee: u64) -> Result<u64, WalletError> {
        if request.source_asset == request.destination_asset {
            return Ok(fee);
        }
        let context = request
            .conversion
            .as_ref()
            .ok_or_else(|| builder_error("conversion requires a pricing record"))?;
        let converted = fee_in_asset_equivalent(
            request.source_asset.ticker(),
            fee,
            &context.pricing_record,
            request.hf_version,
        );
        if converted == 0 {
            return Err(builder_error(format!(
                "Failed to convert zeph value fee to {} equivalent",
                request.source_asset
            )));
        }
        Ok(converted)
    }

    fn input_source<S: OutputSource, R: RngCore + CryptoRng>(
        &self,
        output: &OwnedOutput,
        source: &mut S,
        picker: &GammaPicker,
        ring_size: usize,
        rng: &mut R,
    ) -> Result<InputSource, WalletError> {
        let one_time_secret = self.scanner.output_secret_key(output)?;
        let key_image = output.key_image.ok_or(WalletError::ViewOnlyWallet)?;
        let ring = DecoySelector::new(ring_size).select(source, picker, output, rng)?;
        Ok(InputSource {
            output: output.clone(),
            one_time_secret,
            key_image,
            ring,
        })
    }

    /// Select inputs covering `needed` plus the fee for `n_outputs`. One
    /// input is preferred, as in `pick_preferred_rct_inputs`; otherwise the
    /// largest outputs are taken first.
    ///
    /// `min_fee` is a floor from an earlier attempt whose real weight needed
    /// more than the estimate; selection then covers that fee too.
    fn select_inputs(
        request: &TransferRequest,
        candidates: &[OwnedOutput],
        needed: u64,
        n_outputs: usize,
        extra: usize,
        min_fee: u64,
    ) -> Result<(Vec<OwnedOutput>, u64), WalletError> {
        let fee_one = Self::estimate_fee(request, 1, n_outputs, extra)?.max(min_fee);
        if let Some(single) = candidates
            .iter()
            .filter(|output| output.amount >= needed.saturating_add(fee_one))
            .min_by_key(|output| output.amount)
        {
            return Ok((vec![single.clone()], fee_one));
        }
        let mut sorted = candidates.to_vec();
        sorted.sort_by_key(|output| std::cmp::Reverse(output.amount));
        let mut selected = Vec::new();
        let mut found = 0_u64;
        for output in sorted {
            found = found.saturating_add(output.amount);
            selected.push(output);
            if estimate_tx_weight(selected.len(), request.ring_size, n_outputs, extra)
                > TX_WEIGHT_TARGET
            {
                return Err(builder_error("transaction would be too big"));
            }
            let fee = Self::estimate_fee(request, selected.len(), n_outputs, extra)?.max(min_fee);
            if found >= needed.saturating_add(fee) {
                return Ok((selected, fee));
            }
        }
        Err(builder_error(format!(
            "not enough unlocked money: available {found}, needed {needed} plus fee"
        )))
    }

    fn build_request(
        &self,
        request: &TransferRequest,
        destinations: Vec<Destination>,
        inputs: Vec<InputSource>,
        fee: u64,
        conversion: Option<ConversionContext>,
    ) -> Result<BuildRequest, WalletError> {
        Ok(BuildRequest {
            network: self.scanner.primary_address().network,
            hf_version: request.hf_version,
            source_asset: request.source_asset,
            destination_asset: request.destination_asset,
            destinations,
            change_address: self.change_address(request.account)?,
            sender_view_secret: self.scanner.view_secret().clone(),
            inputs,
            fee,
            unlock_time: request.unlock_time,
            conversion,
        })
    }

    /// Build one transaction for all destinations (`transfer`).
    pub fn transfer<S: OutputSource>(
        &self,
        request: &TransferRequest,
        source: &mut S,
    ) -> Result<BuiltTransaction, WalletError> {
        let mut built =
            self.transfer_batches(request, source, std::slice::from_ref(&request.destinations))?;
        Ok(built.remove(0))
    }

    /// Build one or more transactions (`transfer_split`). Destinations are
    /// batched so each transaction stays within the Bulletproof+ output cap,
    /// and every batch spends a disjoint set of inputs, so the resulting
    /// transactions can be relayed concurrently.
    pub fn transfer_split<S: OutputSource>(
        &self,
        request: &TransferRequest,
        source: &mut S,
    ) -> Result<Vec<BuiltTransaction>, WalletError> {
        let per_tx = if request.source_asset == request.destination_asset {
            BULLETPROOF_PLUS_MAX_OUTPUTS - 1
        } else {
            1
        };
        let batches: Vec<Vec<Destination>> = request
            .destinations
            .chunks(per_tx)
            .map(<[Destination]>::to_vec)
            .collect();
        self.transfer_batches(request, source, &batches)
    }

    fn transfer_batches<S: OutputSource>(
        &self,
        request: &TransferRequest,
        source: &mut S,
        batches: &[Vec<Destination>],
    ) -> Result<Vec<BuiltTransaction>, WalletError> {
        let mut rng = OsRng;
        if batches.is_empty() || batches.iter().any(Vec::is_empty) {
            return Err(builder_error("no destinations"));
        }
        let conversion = request.source_asset != request.destination_asset;
        let offsets = source.rct_offsets(request.source_asset)?;
        let picker = GammaPicker::new(offsets)?;
        let mut used = HashSet::new();
        let mut built = Vec::with_capacity(batches.len());
        for destinations in batches {
            let n_outputs = destinations.len() + 1 + if conversion { 2 } else { 0 };
            if n_outputs > BULLETPROOF_PLUS_MAX_OUTPUTS {
                return Err(builder_error("too many destinations for one transaction"));
            }
            let needed = destinations
                .iter()
                .try_fold(0_u64, |sum, destination| {
                    sum.checked_add(destination.amount)
                })
                .ok_or_else(|| builder_error("tx sum overflow"))?;
            let extra = if destinations
                .iter()
                .any(|destination| destination.address.payment_id.is_some())
            {
                ENCRYPTED_PAYMENT_ID_EXTRA_SIZE
            } else {
                0
            };
            let candidates = self.candidates(request, &used);
            // Build, then raise the fee if the real weight demands it, as the
            // `while (needed_fee > test_ptx.fee)` loop does. When the larger
            // fee no longer fits the chosen inputs, inputs are selected again
            // with that fee as a floor instead of failing with "not enough
            // money" while other outputs could pay. A transaction is never
            // returned paying less than its real weight requires.
            let mut min_fee = 0;
            let mut selection: Option<(Vec<KeyImage>, Vec<InputSource>)> = None;
            let mut attempt = 0;
            let tx = loop {
                attempt += 1;
                if attempt > MAX_FEE_ATTEMPTS {
                    return Err(builder_error("transaction fee did not converge"));
                }
                let (selected, fee) =
                    Self::select_inputs(request, &candidates, needed, n_outputs, extra, min_fee)?;
                let images: Vec<KeyImage> = selected
                    .iter()
                    .filter_map(|output| output.key_image)
                    .collect();
                let inputs = match selection.take() {
                    Some((previous, inputs)) if previous == images => inputs,
                    _ => {
                        let mut inputs = Vec::with_capacity(selected.len());
                        for output in &selected {
                            inputs.push(self.input_source(
                                output,
                                source,
                                &picker,
                                request.ring_size,
                                &mut rng,
                            )?);
                        }
                        inputs
                    }
                };
                let tx = construct_transaction(
                    self.build_request(
                        request,
                        destinations.clone(),
                        inputs.clone(),
                        fee,
                        request.conversion.clone(),
                    )?,
                    &mut rng,
                )?;
                let needed_fee = Self::convert_fee(
                    request,
                    calculate_fee_from_weight(
                        request.fee.base_fee,
                        tx.weight,
                        request.fee.quantization_mask,
                    ),
                )?;
                if needed_fee <= fee {
                    break tx;
                }
                min_fee = needed_fee;
                selection = Some((images, inputs));
            };
            used.extend(tx.spent_key_images.iter().copied());
            built.push(tx);
        }
        Ok(built)
    }

    /// `sweep_all`: spend every unlocked output of the source asset (below
    /// `below_amount` when nonzero) to `address`, split over `outputs`
    /// equal outputs, batching inputs to respect the weight target.
    pub fn sweep_all<S: OutputSource>(
        &self,
        request: &TransferRequest,
        source: &mut S,
        address: Address,
        outputs: usize,
        below_amount: u64,
    ) -> Result<Vec<BuiltTransaction>, WalletError> {
        let mut rng = OsRng;
        if request.source_asset != request.destination_asset {
            return Err(builder_error("sweep_all does not convert assets"));
        }
        let outputs = outputs.clamp(1, BULLETPROOF_PLUS_MAX_OUTPUTS - 1);
        let mut candidates: Vec<OwnedOutput> = self
            .candidates(request, &HashSet::new())
            .into_iter()
            .filter(|output| below_amount == 0 || output.amount < below_amount)
            .collect();
        if candidates.is_empty() {
            return Err(builder_error(
                "No unlocked balance in the specified account",
            ));
        }
        candidates.sort_by_key(|output| std::cmp::Reverse(output.amount));
        let offsets = source.rct_offsets(request.source_asset)?;
        let picker = GammaPicker::new(offsets)?;
        let mut built = Vec::new();
        let mut remaining = candidates.as_slice();
        while !remaining.is_empty() {
            let mut count = remaining.len();
            while count > 1
                && estimate_tx_weight(count, request.ring_size, outputs, 0) > TX_WEIGHT_TARGET
            {
                count -= 1;
            }
            let (batch, rest) = remaining.split_at(count);
            remaining = rest;
            let total = batch
                .iter()
                .try_fold(0_u64, |sum, output| sum.checked_add(output.amount))
                .ok_or_else(|| builder_error("input sum overflow"))?;
            let mut fee = Self::estimate_fee(request, batch.len(), outputs, 0)?;
            let mut inputs = Vec::with_capacity(batch.len());
            for output in batch {
                inputs.push(self.input_source(
                    output,
                    source,
                    &picker,
                    request.ring_size,
                    &mut rng,
                )?);
            }
            let mut attempt = 0;
            let tx = loop {
                attempt += 1;
                if attempt > MAX_FEE_ATTEMPTS {
                    return Err(builder_error("transaction fee did not converge"));
                }
                let available = total
                    .checked_sub(fee)
                    .filter(|amount| *amount >= outputs as u64)
                    .ok_or_else(|| builder_error("sweep amount does not cover the fee"))?;
                let share = available / outputs as u64;
                // The payment id of an integrated address goes into extra
                // once, as wallet2 does by sending to the plain account
                // address; only the first output carries it here, so a
                // multi-output sweep is not refused as "a single payment id
                // is allowed per transaction".
                let mut destinations: Vec<Destination> = (0..outputs)
                    .map(|index| Destination {
                        address: if index == 0 {
                            address
                        } else {
                            Address {
                                payment_id: None,
                                ..address
                            }
                        },
                        amount: share,
                    })
                    .collect();
                destinations[0].amount += available - share * outputs as u64;
                let tx = construct_transaction(
                    self.build_request(request, destinations, inputs.clone(), fee, None)?,
                    &mut rng,
                )?;
                let needed_fee = calculate_fee_from_weight(
                    request.fee.base_fee,
                    tx.weight,
                    request.fee.quantization_mask,
                );
                if needed_fee <= fee {
                    break tx;
                }
                fee = needed_fee;
            };
            built.push(tx);
        }
        Ok(built)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weight_estimate_matches_cxx_formula_points() {
        // 1 input, 2 outputs, ring 16: hand-evaluated estimate_rct_tx_size.
        let size = 7
            + (1 + 6 + 32 + 32 + 4)
            + 2 * 42
            + 1
            + (2 * 7 + 6) * 32
            + 3
            + (32 * 16 + 64)
            + 2
            + 32
            + 16
            + 64
            + 4;
        assert_eq!(estimate_rct_tx_size(1, 16, 2, 0), size);
        assert_eq!(estimate_tx_weight(1, 16, 2, 0), size);
        // Clawback applies above two outputs.
        assert!(estimate_tx_weight(1, 16, 4, 0) > estimate_rct_tx_size(1, 16, 4, 0));
    }

    #[test]
    fn fee_rounds_up_to_quantization_mask() {
        assert_eq!(calculate_fee_from_weight(20_000, 1_501, 10_000), 30_020_000);
        assert_eq!(calculate_fee_from_weight(3, 7, 1), 21);
        assert_eq!(calculate_fee_from_weight(3, 7, 0), 21);
    }

    /// `ZEPH-SB-009`: non-finite, negative, or oversized quotients are bad
    /// picks; NaN no longer saturates to index zero.
    #[test]
    fn zeph_sb_009_gamma_picker_rejects_non_finite_indices() {
        assert_eq!(output_index_from_age(f64::NAN, 1.0), None);
        assert_eq!(output_index_from_age(1.0, f64::NAN), None);
        assert_eq!(output_index_from_age(1.0, 0.0), None);
        assert_eq!(output_index_from_age(1.0, -1.0), None);
        assert_eq!(output_index_from_age(f64::INFINITY, 1.0), None);
        assert_eq!(output_index_from_age(-1.0, 1.0), None);
        assert_eq!(output_index_from_age(6.32624e64, 1.0), None);
        assert_eq!(
            output_index_from_age(18_446_744_073_709_551_616.0, 1.0),
            None
        );
        // An infinite average (no outputs in the window) is a bad pick, not
        // a collapse of every decoy onto the newest block.
        assert_eq!(output_index_from_age(0.0, f64::INFINITY), None);
        assert_eq!(output_index_from_age(240.0, 120.0), Some(2));
    }

    /// `ZEPH-SB-002` / ground truth `SB-005`: short and empty distributions
    /// are rejected instead of indexing before the start of the offsets, and a
    /// non-cumulative distribution from a hostile daemon is refused.
    #[test]
    fn gamma_picker_rejects_short_empty_and_decreasing_distributions() {
        for length in 0..CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE as usize {
            let offsets: Vec<u64> = (1..=length as u64).collect();
            assert!(GammaPicker::new(offsets).is_err(), "length {length}");
        }
        assert!(GammaPicker::new(vec![0; 12]).is_err());
        let mut decreasing: Vec<u64> = (1..=20).map(|i| i * 10).collect();
        decreasing[15] = 5;
        assert!(GammaPicker::new(decreasing).is_err());
        let exact: Vec<u64> = (1..=CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE).collect();
        assert!(GammaPicker::new(exact).is_ok());
    }

    #[test]
    fn gamma_picker_stays_in_range() {
        let offsets: Vec<u64> = (1..=5_000).map(|block| block * 3).collect();
        let picker = GammaPicker::new(offsets).unwrap();
        assert_eq!(picker.num_rct_outputs(), 3 * (5_000 - 9));
        let mut rng = OsRng;
        let mut picked = 0;
        for _ in 0..2_000 {
            if let Some(index) = picker.pick(&mut rng) {
                assert!(index < picker.num_rct_outputs());
                picked += 1;
            }
        }
        assert!(picked > 1_000);
        assert!(GammaPicker::new(vec![1; 5]).is_err());
        assert!(GammaPicker::new(vec![0; 20]).is_err());
    }

    /// `ZEPH-RS-16`, checked against `wallet2.cpp`: `gamma_picker::pick`
    /// uses `std::lower_bound`, so an index equal to a block's cumulative
    /// count maps to that block. The audit's proposed `upper_bound` would
    /// diverge from every C++ wallet and fingerprint Rust-built rings, so
    /// the C++ behavior is pinned here.
    #[test]
    fn zeph_rs_16_gamma_picker_block_search_is_std_lower_bound() {
        let offsets = [1_u64, 2, 3, 3, 7];
        for (target, expected) in [(0, 0), (1, 0), (2, 1), (3, 2), (4, 4), (7, 4), (8, 5)] {
            assert_eq!(lower_bound(&offsets, target), expected, "target {target}");
        }
        assert_eq!(lower_bound(&[], 5), 0);
    }

    /// `ZEPH-RS-16`: an asset with no new outputs during the last year made
    /// the C++ average output time `+inf`, collapsing every decoy onto the
    /// newest block. The picker now averages over the whole distribution,
    /// stays finite, and still produces picks.
    #[test]
    fn zeph_rs_16_quiet_asset_keeps_a_finite_average_output_time() {
        let blocks_in_a_year = (86_400 * 365 / DIFFICULTY_TARGET_V2) as usize;
        let mut offsets = vec![600_u64; blocks_in_a_year + 50];
        for (block, offset) in offsets.iter_mut().take(40).enumerate() {
            *offset = 15 * (block as u64 + 1);
        }
        let picker = GammaPicker::new(offsets.clone()).unwrap();
        assert!(picker.average_output_time.is_finite());
        assert!(picker.average_output_time > 0.0);
        let expected = DIFFICULTY_TARGET_V2 as f64 * offsets.len() as f64 / 600.0;
        assert!((picker.average_output_time - expected).abs() < 1e-6);
        let mut rng = OsRng;
        let picks: HashSet<u64> = (0..2_000).filter_map(|_| picker.pick(&mut rng)).collect();
        assert!(picks.len() > 1, "picks spread over more than one output");
        assert!(picks.iter().all(|index| *index < picker.num_rct_outputs()));
    }

    #[test]
    fn relative_offsets_match_cxx() {
        let ring = Ring {
            members: [5_u64, 9, 20]
                .iter()
                .map(|index| RingMember {
                    global_index: *index,
                    key: PublicKey::default(),
                    commitment: PublicKey::default(),
                    unlocked: true,
                })
                .collect(),
            real_index: 1,
        };
        assert_eq!(ring.relative_offsets(), vec![5, 4, 11]);
    }

    #[test]
    fn rand_idx_is_bounded() {
        let mut rng = OsRng;
        for n in [1_u64, 2, 3, 1_800, u64::MAX] {
            for _ in 0..100 {
                assert!(rand_idx(&mut rng, n) < n.max(1));
            }
        }
    }
}
