//! Difficulty and block weight policy ported from the C++ reference.
//!
//! The functions here mirror the read-only helpers used by
//! `core_rpc_server::on_get_info` and `Blockchain::get_difficulty_for_next_block`:
//!
//! - `next_difficulty` and `next_difficulty_v2` from
//!   `../reference/zephyr/src/cryptonote_basic/difficulty.cpp`: the classic
//!   CryptoNote retarget used while the next block is version 1, and the
//!   LWMA retarget used from hard fork 2 onward,
//! - `epee::misc_utils::median`, the even-size averaging rule used for the
//!   short term block weight window,
//! - `Blockchain::update_next_cumulative_weight_limit` and
//!   `Blockchain::get_next_long_term_block_weight`: the short term median
//!   over the last 100 block weights, the long term median over the last
//!   100000 long term block weights once the chain is that long, the surge
//!   factor cap, the full reward zone floor, and the doubled weight limit,
//! - `epee::misc_utils::rolling_median_t`, the sliding window behind the
//!   long term median cache.
//!
//! The window sizes were re-verified against `cryptonote_config.h` for
//! `ZR-06`: `DIFFICULTY_BLOCKS_COUNT_V2` is defined as `DIFFICULTY_WINDOW_V2`
//! (70), not `DIFFICULTY_WINDOW_V2 + 1`, so `get_difficulty_for_next_block`
//! hands `next_difficulty_v2` 70 entries and the helper resets `N` to 69 solve
//! times. Reading 71 entries would fork from the reference. The v1 window is
//! `DIFFICULTY_BLOCKS_COUNT = DIFFICULTY_WINDOW + DIFFICULTY_LAG` (735).
//!
//! The golden header window in `vectors/devnet_ma_window.json` runs at
//! fixed difficulty one, so it does not exercise the retarget arithmetic;
//! the unit tests below pin the window bookkeeping and hand computed
//! reference values instead.

use std::collections::VecDeque;

use zephyr_primitives::hardforks::{fork_version_for_height, schedule};
use zephyr_primitives::Network;

use crate::storage::{NodeError, NodeStore};

/// Number of blocks used by the LWMA v2 retarget, `DIFFICULTY_WINDOW_V2`.
pub const DIFFICULTY_WINDOW_V2: usize = 70;
/// Entries `get_difficulty_for_next_block` reads for the v2 retarget,
/// `DIFFICULTY_BLOCKS_COUNT_V2`, which the C++ config defines as
/// `DIFFICULTY_WINDOW_V2`.
pub const DIFFICULTY_BLOCKS_COUNT_V2: usize = DIFFICULTY_WINDOW_V2;
/// Number of blocks used by the v1 retarget, `DIFFICULTY_WINDOW`.
pub const DIFFICULTY_WINDOW: usize = 720;
/// `DIFFICULTY_LAG`.
pub const DIFFICULTY_LAG: usize = 15;
/// `DIFFICULTY_CUT`: timestamps cut from each end after sorting.
pub const DIFFICULTY_CUT: usize = 60;
/// Entries read for the v1 retarget, `DIFFICULTY_BLOCKS_COUNT`.
pub const DIFFICULTY_BLOCKS_COUNT: usize = DIFFICULTY_WINDOW + DIFFICULTY_LAG;
/// Number of blocks used by the short term block weight median,
/// `CRYPTONOTE_REWARD_BLOCKS_WINDOW`.
pub const REWARD_BLOCKS_WINDOW: usize = 100;
/// Size in blocks of the long term block weight window,
/// `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`.
pub const LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE: u64 = 100_000;
/// Block weight that always receives the full reward,
/// `CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5`, which `get_min_block_weight`
/// returns for every hard fork version.
pub const FULL_REWARD_ZONE: u64 = 300_000;
/// `CRYPTONOTE_SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR`: the effective median is
/// at most this many times the long term effective median.
pub const SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR: u64 = 50;
/// Target seconds per block after the first hard fork,
/// `DIFFICULTY_TARGET_V2`.
pub const DIFFICULTY_TARGET_V2: u64 = 120;

/// The `epee::misc_utils::median` rule.
///
/// Odd sized inputs return the middle element. Even sized inputs return
/// `a / 2 + b / 2 + ((a % 2) + (b % 2)) / 2` of the two middle elements, the
/// overflow safe average used by the C++ helper. An empty input returns zero.
#[must_use]
pub fn median(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[n]
    } else {
        let (a, b) = (sorted[n - 1], sorted[n]);
        a / 2 + b / 2 + ((a % 2) + (b % 2)) / 2
    }
}

/// The LWMA v2 difficulty retarget, `next_difficulty_v2`.
///
/// `timestamps` and `cumulative_difficulties` are the last up to 70 blocks in
/// ascending height order and must have the same length. The C++ node feeds
/// exactly `DIFFICULTY_BLOCKS_COUNT_V2` (70) entries once the chain is long
/// enough, so the helper always takes the `N = n - 1` branch and averages 69
/// solve times; an input longer than 70 is truncated to the first 71
/// entries exactly like `resize(N + 1)`, which only direct callers reach.
///
/// Shorter inputs use the C++ short chain rule: fewer than six blocks return
/// the genesis difficulty of one, and otherwise the effective window is
/// `length - 1`.
///
/// The arithmetic follows the consensus preserving `ZEPH-SB-008` hardening of
/// the reference helper: solve times are formed in unsigned arithmetic and
/// clamped to `[-7 * T, 7 * T]` before they are signed, `7 * T` saturates for
/// absurd targets, and the final `double` to `uint64_t` conversion maps NaN
/// and negative values to one and values at or above `2^64` to `u64::MAX`.
/// For every valid input (`T` of 60 or 120 and real timestamps) the floating
/// point operations run in the same order as the C++ code and the result is
/// bit identical; extreme peer supplied timestamps can no longer overflow.
#[must_use]
pub fn next_difficulty(
    timestamps: &[u64],
    cumulative_difficulties: &[u128],
    target_seconds: u64,
) -> u64 {
    let limit = DIFFICULTY_WINDOW_V2 + 1;
    let length = timestamps.len().min(cumulative_difficulties.len());
    let timestamps = &timestamps[..length.min(limit)];
    let cumulative = &cumulative_difficulties[..length.min(limit)];

    let mut n = timestamps.len();
    if n < 6 {
        return 1;
    }
    if n < DIFFICULTY_WINDOW_V2 + 1 {
        n -= 1;
    } else {
        n = DIFFICULTY_WINDOW_V2;
    }

    let target = i64::try_from(target_seconds).unwrap_or(i64::MAX);
    let max_solve_time = if target_seconds > (i64::MAX / 7) as u64 {
        i64::MAX
    } else {
        (target_seconds * 7) as i64
    };
    let adjust = 0.998_f64;
    // `N * (N + 1) / 2` is integer arithmetic in the C++ helper before the
    // value is widened into a double.
    let k = ((n * (n + 1)) / 2) as f64;

    let mut lwma = 0.0_f64;
    let mut sum_inverse_difficulty = 0.0_f64;
    for i in 1..=n {
        let solve_time = clamped_solve_time(timestamps[i], timestamps[i - 1], max_solve_time);
        // `difficulty_type::convert_to<uint64_t>` keeps the low 64 bits.
        let difficulty = cumulative[i].wrapping_sub(cumulative[i - 1]) as u64;
        // `(int64_t)(solveTime * i)`: the product wraps in two's complement.
        lwma += solve_time.wrapping_mul(i as i64) as f64 / k;
        sum_inverse_difficulty += 1.0 / difficulty as f64;
    }

    if (lwma.round() as i64) < target / 20 {
        lwma = (target / 20) as f64;
    }

    let harmonic_mean = n as f64 / sum_inverse_difficulty * adjust;
    let next = harmonic_mean * target as f64 / lwma;
    difficulty_from_f64(next)
}

/// One LWMA solve time, `timestamps[i] - timestamps[i - 1]` clamped to
/// `[-max_solve_time, max_solve_time]` without signed overflow.
fn clamped_solve_time(current: u64, previous: u64, max_solve_time: i64) -> i64 {
    let limit = max_solve_time.unsigned_abs();
    if current >= previous {
        let delta = current - previous;
        if delta > limit {
            max_solve_time
        } else {
            delta as i64
        }
    } else {
        let delta = previous - current;
        if delta > limit {
            -max_solve_time
        } else {
            -(delta as i64)
        }
    }
}

/// The guarded `static_cast<uint64_t>(nextDifficulty)` of `ZEPH-SB-008`.
fn difficulty_from_f64(value: f64) -> u64 {
    if value.is_nan() || value < 0.0 {
        return 1;
    }
    // 2^64 as a double; `+inf` also lands here.
    if value >= 18_446_744_073_709_551_616.0 {
        return u64::MAX;
    }
    value as u64
}

/// The classic CryptoNote retarget, `next_difficulty`, used while the next
/// block is version 1.
///
/// The newest `DIFFICULTY_LAG` entries are cut by keeping the first
/// `DIFFICULTY_WINDOW`, timestamps are sorted, `DIFFICULTY_CUT` outliers are
/// trimmed from each end of a full window, and the work over the span is
/// divided by the time span rounding up, in 256 bit arithmetic. The C++
/// result is a 128 bit `difficulty_type`; it is saturated to `u64` here
/// because the store keeps 64 bit per block difficulties, which the version
/// 1 era never approaches.
#[must_use]
pub fn next_difficulty_v1(
    timestamps: &[u64],
    cumulative_difficulties: &[u128],
    target_seconds: u64,
) -> u64 {
    let length = timestamps
        .len()
        .min(cumulative_difficulties.len())
        .min(DIFFICULTY_WINDOW);
    if length <= 1 {
        return 1;
    }
    let mut sorted = timestamps[..length].to_vec();
    sorted.sort_unstable();
    let cumulative = &cumulative_difficulties[..length];
    let kept = DIFFICULTY_WINDOW - 2 * DIFFICULTY_CUT;
    let (cut_begin, cut_end) = if length <= kept {
        (0, length)
    } else {
        let begin = (length - kept).div_ceil(2);
        (begin, begin + kept)
    };
    let time_span = match sorted[cut_end - 1].wrapping_sub(sorted[cut_begin]) {
        0 => 1,
        span => span,
    };
    let total_work = cumulative[cut_end - 1].wrapping_sub(cumulative[cut_begin]);
    // (total_work * target + time_span - 1) / time_span in 256 bits.
    let (high, low) = widening_mul(total_work, u128::from(target_seconds));
    let (high, low) = add_u128(high, low, u128::from(time_span - 1));
    let Some(result) = div_u256_by_u64(high, low, time_span) else {
        // `res > max128bit` returns zero in C++.
        return 0;
    };
    u64::try_from(result).unwrap_or(u64::MAX)
}

fn widening_mul(left: u128, right: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let (a1, a0) = (left >> 64, left & MASK);
    let (b1, b0) = (right >> 64, right & MASK);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let middle = (p00 >> 64) + (p01 & MASK) + (p10 & MASK);
    let low = (p00 & MASK) | (middle << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (middle >> 64);
    (high, low)
}

fn add_u128(high: u128, low: u128, addend: u128) -> (u128, u128) {
    let (low, carry) = low.overflowing_add(addend);
    (high.wrapping_add(u128::from(carry)), low)
}

/// Divide a 256 bit value by a 64 bit divisor, returning `None` when the
/// quotient does not fit in 128 bits.
fn div_u256_by_u64(high: u128, low: u128, divisor: u64) -> Option<u128> {
    let divisor = u128::from(divisor);
    if high >= divisor {
        return None;
    }
    // Schoolbook division in 64 bit digits.
    let digits = [(low & u128::from(u64::MAX)), low >> 64];
    let mut remainder = high;
    let mut quotient = 0_u128;
    for digit in digits.iter().rev() {
        let current = (remainder << 64) | digit;
        quotient = (quotient << 64) | (current / divisor);
        remainder = current % divisor;
    }
    Some(quotient)
}

/// The hard fork version of the next block for the chain in `store`.
///
/// `get_difficulty_for_next_block` reads `get_current_hard_fork_version()`,
/// which after the tip has been added is the version scheduled for the next
/// height. A network without a static schedule (fakechain) follows the
/// version of its tip.
pub fn next_block_version(store: &NodeStore, network: Network) -> Result<u8, NodeError> {
    let chain_height = store.chain_height()?;
    if schedule(network).forks.is_empty() {
        return Ok(match store.tip()? {
            Some((height, _)) => store
                .height_meta(height)?
                .map_or(1, |meta| meta.major_version.max(1)),
            None => 1,
        });
    }
    Ok(fork_version_for_height(network, chain_height))
}

/// The next block difficulty for the chain stored in `store`.
///
/// This is the single store backed retarget used by the P2P shadow sync, the
/// RPC `get_info` handler, and (through `ValidatorConfig::fixed_difficulty`)
/// the block validator. `fixed` mirrors `zephyrd --fixed-difficulty`.
/// `hf_version` is the version of the next block (see
/// [`next_block_version`]): version 1 reads the last
/// `DIFFICULTY_BLOCKS_COUNT` (735) blocks for the classic retarget, later
/// versions the last `DIFFICULTY_BLOCKS_COUNT_V2` (70) for LWMA. Genesis is
/// never part of the window, exactly like the C++ `offset == 0` adjustment.
pub fn next_difficulty_for_store(
    store: &NodeStore,
    fixed: Option<u64>,
    hf_version: u8,
) -> Result<u64, NodeError> {
    if let Some(fixed) = fixed {
        return Ok(fixed);
    }
    let chain_height = store.chain_height()?;
    if chain_height == 0 {
        return Ok(1);
    }
    let count = difficulty_blocks_count(hf_version);
    let offset = difficulty_window_start(chain_height, count);
    if offset >= chain_height {
        return Ok(1);
    }
    let metas = store.meta_range(offset, chain_height - 1)?;
    let timestamps: Vec<u64> = metas.iter().map(|meta| meta.timestamp).collect();
    let cumulative: Vec<u128> = metas
        .iter()
        .map(|meta| meta.cumulative_difficulty)
        .collect();
    Ok(next_difficulty_for_window(
        &timestamps,
        &cumulative,
        hf_version,
    ))
}

/// Number of blocks in the retarget window for a block of `hf_version`.
#[must_use]
pub fn difficulty_blocks_count(hf_version: u8) -> usize {
    if hf_version <= 1 {
        DIFFICULTY_BLOCKS_COUNT
    } else {
        DIFFICULTY_BLOCKS_COUNT_V2
    }
}

/// The retarget for a block of `hf_version` from its window of timestamps
/// and cumulative difficulties, oldest first: [`next_difficulty_v1`] for
/// version 1 and the LWMA [`next_difficulty`] afterwards. Shared by the
/// stored chain and by alternative chains during a reorganisation.
#[must_use]
pub fn next_difficulty_for_window(
    timestamps: &[u64],
    cumulative_difficulties: &[u128],
    hf_version: u8,
) -> u64 {
    if hf_version <= 1 {
        next_difficulty_v1(timestamps, cumulative_difficulties, DIFFICULTY_TARGET_V2)
    } else {
        next_difficulty(timestamps, cumulative_difficulties, DIFFICULTY_TARGET_V2)
    }
}

/// First height of the retarget window for a chain of `chain_height`
/// blocks: `height - min(height, count)`, moved off genesis.
#[must_use]
pub fn difficulty_window_start(chain_height: u64, count: usize) -> u64 {
    chain_height.saturating_sub(count as u64).max(1)
}

/// `get_min_block_weight(version)`: the block weight that always receives
/// the full reward. The Zephyr helper returns
/// `CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5` for every hard fork
/// version, HF1 through HF11 (the V1 and V2 zones of the Monero code base
/// are never used).
#[must_use]
pub const fn full_reward_zone(_version: u8) -> u64 {
    FULL_REWARD_ZONE
}

/// Short term block weight median clamped to the full reward zone.
///
/// This is the `db_height < CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`
/// branch of `update_next_cumulative_weight_limit`. The result is never below
/// [`FULL_REWARD_ZONE`]. Use [`block_weight_limits`] for a chain of any
/// height.
#[must_use]
pub fn weight_median(weights: &[u64]) -> u64 {
    block_weight_limits(weights, None).median
}

/// Cumulative block weight limit for the next block, twice the weight median.
#[must_use]
pub fn weight_limit(weights: &[u64]) -> u64 {
    block_weight_limits(weights, None).limit
}

/// `m_long_term_effective_median_block_weight`: the long term median,
/// never below `CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5`.
#[must_use]
pub fn long_term_effective_median(long_term_median: u64) -> u64 {
    long_term_median.max(FULL_REWARD_ZONE)
}

/// The block weight policy that applies to the next block, the state
/// `Blockchain::update_next_cumulative_weight_limit` leaves behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockWeightLimits {
    /// `m_current_block_cumul_weight_median`: the median weight
    /// `get_block_reward` receives, never below the full reward zone.
    pub median: u64,
    /// `m_current_block_cumul_weight_limit`: twice the median.
    pub limit: u64,
    /// Median of the long term block weights of the last
    /// `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE` blocks, `None` while
    /// the chain is shorter than that window.
    pub long_term_median: Option<u64>,
}

impl BlockWeightLimits {
    /// `get_next_long_term_block_weight(block_weight)` for the next block.
    #[must_use]
    pub fn next_long_term_block_weight(&self, block_weight: u64) -> u64 {
        next_long_term_block_weight(block_weight, self.long_term_median)
    }
}

/// `update_next_cumulative_weight_limit` for a chain whose last
/// `CRYPTONOTE_REWARD_BLOCKS_WINDOW` block weights are `short_term_weights`.
///
/// `long_term_median` is the median of the long term weights of the last
/// `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE` blocks once the chain
/// holds that many blocks, and `None` before. Without it the median is the
/// short term median; with it the median is the short term median bounded
/// below by the long term effective median and above by
/// `CRYPTONOTE_SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR` times that median. In
/// both branches the result is raised to the full reward zone, and the
/// limit is twice the median. The products wrap like the C++ `uint64_t`
/// arithmetic.
#[must_use]
pub fn block_weight_limits(
    short_term_weights: &[u64],
    long_term_median: Option<u64>,
) -> BlockWeightLimits {
    // The hard fork version only selects `get_min_block_weight`, which is
    // the same for every version.
    let full_reward_zone = full_reward_zone(0);
    let short_term_median = median(short_term_weights);
    let mut median = match long_term_median {
        None => short_term_median,
        Some(long_term_median) => {
            let effective = long_term_effective_median(long_term_median);
            short_term_median
                .max(effective)
                .min(SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR.wrapping_mul(effective))
        }
    };
    if median <= full_reward_zone {
        median = full_reward_zone;
    }
    BlockWeightLimits {
        median,
        limit: median.wrapping_mul(2),
        long_term_median,
    }
}

/// `Blockchain::get_next_long_term_block_weight(block_weight)`.
///
/// While the chain is shorter than the long term window (`long_term_median`
/// is `None`) the long term weight is the block weight itself. Afterwards
/// it is the block weight bounded to
/// `[effective * 10 / 17, effective + effective * 7 / 10]`, where
/// `effective` is the long term effective median.
#[must_use]
pub fn next_long_term_block_weight(block_weight: u64, long_term_median: Option<u64>) -> u64 {
    let Some(long_term_median) = long_term_median else {
        return block_weight;
    };
    let effective = long_term_effective_median(long_term_median);
    let block_weight = block_weight.max(effective.wrapping_mul(10) / 17);
    let short_term_constraint = effective.wrapping_add(effective.wrapping_mul(7) / 10);
    block_weight.min(short_term_constraint)
}

/// The weight policy for the block after the store tip.
///
/// `db_height` is the C++ `m_db->height()`: the tip height plus one. The
/// short term window is the weights of the last
/// [`REWARD_BLOCKS_WINDOW`] blocks; from a `db_height` of
/// [`LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`] on, the long term median of the
/// last [`LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`] blocks applies as well.
pub fn block_weight_limits_for_store(store: &NodeStore) -> Result<BlockWeightLimits, NodeError> {
    let db_height = store.tip()?.map_or(0, |(height, _)| height + 1);
    let short_term = store.recent_weights(REWARD_BLOCKS_WINDOW)?;
    let long_term_median = if db_height < LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE {
        None
    } else {
        let count = LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE.min(db_height);
        Some(store.long_term_weight_median(db_height - count, count as usize)?)
    };
    Ok(block_weight_limits(&short_term, long_term_median))
}

/// A sliding window median with the `epee::misc_utils::rolling_median_t`
/// semantics: the window keeps the last `capacity` inserted values, and the
/// median of an even sized window is the overflow safe average of the two
/// middle values, exactly like [`median`].
///
/// The values are kept sorted next to the insertion order, so an insert or
/// eviction is a binary search plus one shift, and the median is a lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RollingMedian {
    capacity: usize,
    window: VecDeque<u64>,
    sorted: Vec<u64>,
}

impl RollingMedian {
    /// An empty window of `capacity` values.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            window: VecDeque::with_capacity(capacity),
            sorted: Vec::with_capacity(capacity),
        }
    }

    /// A window of `capacity` values holding the last `capacity` of
    /// `values`, built with one sort instead of one insert per value.
    #[must_use]
    pub fn from_values(capacity: usize, values: impl IntoIterator<Item = u64>) -> Self {
        let mut window: VecDeque<u64> = values.into_iter().collect();
        while window.len() > capacity {
            window.pop_front();
        }
        let mut sorted: Vec<u64> = window.iter().copied().collect();
        sorted.sort_unstable();
        window.reserve(capacity - window.len());
        sorted.reserve(capacity - sorted.len());
        Self {
            capacity,
            window,
            sorted,
        }
    }

    /// The window capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The number of values in the window.
    #[must_use]
    pub fn len(&self) -> usize {
        self.window.len()
    }

    /// Whether the window is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.window.is_empty()
    }

    /// Insert a value, evicting the oldest one once the window is full.
    ///
    /// Both the insertion and the eviction work at the upper end of the run
    /// of equal values, so only larger values shift. Long term weights are
    /// dominated by one clamped value, which keeps both steps cheap.
    pub fn insert(&mut self, value: u64) {
        if self.capacity == 0 {
            return;
        }
        if self.window.len() == self.capacity {
            if let Some(oldest) = self.window.pop_front() {
                let end = self.sorted.partition_point(|&item| item <= oldest);
                if end > 0 && self.sorted[end - 1] == oldest {
                    self.sorted.remove(end - 1);
                }
            }
        }
        self.window.push_back(value);
        let index = self.sorted.partition_point(|&item| item <= value);
        self.sorted.insert(index, value);
    }

    /// The median of the window, zero when it is empty.
    #[must_use]
    pub fn median(&self) -> u64 {
        let len = self.sorted.len();
        if len == 0 {
            return 0;
        }
        let n = len / 2;
        if len % 2 == 1 {
            self.sorted[n]
        } else {
            let (a, b) = (self.sorted[n - 1], self.sorted[n]);
            a / 2 + b / 2 + ((a % 2) + (b % 2)) / 2
        }
    }
}

/// The 128 bit wide difficulty split used by the C++ `store_128` helper.
///
/// Returns the low 64 bits, the `0x` prefixed lower case hex rendering of the
/// full value, and the high 64 bits.
#[must_use]
pub fn wide(value: u128) -> (u64, String, u64) {
    let low = value as u64;
    let high = (value >> 64) as u64;
    (low, format!("0x{value:x}"), high)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A steady 120 second chain with a constant per block difficulty.
    fn steady(len: usize, step: u64, difficulty: u128) -> (Vec<u64>, Vec<u128>) {
        let timestamps = (0..len as u64).map(|i| 1_600_000_000 + i * step).collect();
        let cumulative = (1..=len as u128).map(|i| i * difficulty).collect();
        (timestamps, cumulative)
    }

    #[test]
    fn steady_chain_is_unchanged_by_the_hardening() {
        // 0.998 * D * T / T for an exact 120 second cadence.
        let (timestamps, cumulative) = steady(71, 120, 1_000_000);
        assert_eq!(next_difficulty(&timestamps, &cumulative, 120), 998_000);
    }

    /// ZEPH-SB-008 line 282: timestamps straddling `i64::MAX` overflowed the
    /// signed delta. The hardened helper clamps to `7 * T` and never panics.
    #[test]
    fn zeph_sb_008_extreme_timestamps_do_not_overflow() {
        let mut timestamps = vec![0_u64; 71];
        for (i, value) in timestamps.iter_mut().enumerate() {
            *value = if i % 2 == 0 { 0 } else { u64::MAX };
        }
        let cumulative: Vec<u128> = (1..=71).collect();
        let _ = next_difficulty(&timestamps, &cumulative, 120);
        let reversed: Vec<u64> = timestamps.iter().map(|value| u64::MAX - value).collect();
        let _ = next_difficulty(&reversed, &cumulative, 120);
        // `9114862282079453940 - 868082074056962962` style deltas from the
        // benchmark reproducer, around the signed boundary.
        let straddle: Vec<u64> = (0..71_u64)
            .map(|i| (i64::MAX as u64).wrapping_add(i.wrapping_mul(0x7000_0000_0000_0000)))
            .collect();
        let _ = next_difficulty(&straddle, &cumulative, 120);
    }

    /// ZEPH-SB-008 line 283: `T * 7` overflowed for absurd targets.
    #[test]
    fn zeph_sb_008_huge_target_does_not_overflow() {
        let (timestamps, cumulative) = steady(71, 120, 1_000);
        for target in [i64::MAX as u64 / 7 + 1, i64::MAX as u64, u64::MAX] {
            let _ = next_difficulty(&timestamps, &cumulative, target);
        }
    }

    /// ZEPH-SB-008 line 295: a NaN or out of range double no longer reaches
    /// the integer cast. A zero target yields `0 / 0`, which the patched C++
    /// helper maps to one.
    #[test]
    fn zeph_sb_008_non_finite_result_is_guarded() {
        let (timestamps, cumulative) = steady(71, 120, 1_000);
        assert_eq!(next_difficulty(&timestamps, &cumulative, 0), 1);
        assert_eq!(difficulty_from_f64(f64::NAN), 1);
        assert_eq!(difficulty_from_f64(-1.0), 1);
        assert_eq!(difficulty_from_f64(f64::NEG_INFINITY), 1);
        assert_eq!(difficulty_from_f64(f64::INFINITY), u64::MAX);
        assert_eq!(difficulty_from_f64(18_446_744_073_709_551_616.0), u64::MAX);
        assert_eq!(difficulty_from_f64(12_345.9), 12_345);
    }

    /// `ZEPH-CSB-006` HF11 vector: a per block cumulative difficulty delta
    /// of `2^64 + 10000` is truncated to 10000 by `convert_to<uint64_t>`.
    /// HF11 consensus keeps the truncation, so the result equals the one for
    /// a plain 10000 delta.
    #[test]
    fn zeph_csb_006_hf11_difficulty_keeps_the_128_to_64_truncation() {
        let (timestamps, small) = steady(71, 120, 10_000);
        let wide: Vec<u128> = (1..=71_u128)
            .map(|i| i * ((1_u128 << 64) + 10_000))
            .collect();
        assert_eq!(
            next_difficulty(&timestamps, &wide, 120),
            next_difficulty(&timestamps, &small, 120)
        );
        // 0.998 * 10000 in IEEE doubles; ZEPH-CSB-006 reports the same 9,979
        // HF11 result for this delta.
        assert_eq!(next_difficulty(&timestamps, &wide, 120), 9_979);
    }

    #[test]
    fn solve_time_clamp_matches_the_signed_reference() {
        for (current, previous) in [(0_u64, 0_u64), (840, 0), (841, 0), (0, 841), (100, 200)] {
            let reference = (current as i64 - previous as i64).clamp(-7 * 120, 7 * 120);
            assert_eq!(clamped_solve_time(current, previous, 840), reference);
        }
    }

    #[test]
    fn store_backed_retarget_honours_fixed_difficulty_and_short_chains() {
        let store = NodeStore::in_memory().unwrap();
        assert_eq!(next_difficulty_for_store(&store, Some(7), 11).unwrap(), 7);
        assert_eq!(next_difficulty_for_store(&store, None, 11).unwrap(), 1);
    }

    /// `ZR-06`: the v2 window is `DIFFICULTY_BLOCKS_COUNT_V2 = 70` entries,
    /// so the LWMA averages `N = 69` solve times. The oldest of 71 blocks
    /// must not influence the result, and the store backed retarget must
    /// equal the helper over exactly heights `H - 70 ..= H - 1`.
    #[test]
    fn zr_06_store_window_is_seventy_entries_and_sixty_nine_solve_times() {
        assert_eq!(DIFFICULTY_BLOCKS_COUNT_V2, 70);
        assert_eq!(
            difficulty_window_start(200, DIFFICULTY_BLOCKS_COUNT_V2),
            130
        );
        assert_eq!(difficulty_window_start(50, DIFFICULTY_BLOCKS_COUNT_V2), 1);
        assert_eq!(difficulty_window_start(800, DIFFICULTY_BLOCKS_COUNT), 65);

        // A chain whose solve times alternate, so every weight matters.
        let store = NodeStore::in_memory().unwrap();
        let mut timestamp = 1_700_000_000_u64;
        let mut cumulative = 0_u128;
        let mut timestamps = Vec::new();
        let mut cumulatives = Vec::new();
        for height in 0..100_u64 {
            timestamp += if height % 3 == 0 { 30 } else { 150 + height };
            cumulative += u128::from(1_000 + height * 7);
            let mut record = crate::storage::BlockRecord::new(height, [height as u8; 32]);
            record.timestamp = timestamp;
            record.cumulative_difficulty = cumulative;
            store.commit_block(&record).unwrap();
            timestamps.push(timestamp);
            cumulatives.push(cumulative);
        }
        let expected = next_difficulty(&timestamps[30..100], &cumulatives[30..100], 120);
        assert_eq!(
            next_difficulty_for_store(&store, None, 11).unwrap(),
            expected
        );
        // Using 71 entries (70 solve times) gives a different value, so the
        // window size is observable.
        let seventy_one = next_difficulty(&timestamps[29..100], &cumulatives[29..100], 120);
        assert_ne!(expected, seventy_one);
        // Hand computed reference: with n = 70 entries the helper uses
        // N = 69, k = 69 * 70 / 2 = 2415.
        let n = 69_usize;
        let k = (n * (n + 1) / 2) as f64;
        let mut lwma = 0.0_f64;
        let mut inverse = 0.0_f64;
        for i in 1..=n {
            let solve = timestamps[30 + i] as i64 - timestamps[30 + i - 1] as i64;
            let solve = solve.clamp(-840, 840);
            lwma += (solve * i as i64) as f64 / k;
            inverse += 1.0 / (cumulatives[30 + i] - cumulatives[30 + i - 1]) as f64;
        }
        let reference = (n as f64 / inverse * 0.998 * 120.0 / lwma) as u64;
        assert_eq!(expected, reference);
    }

    /// `ZR-06`: the v1 retarget applies while the next block is version 1,
    /// with the 735 entry window, the lag cut, and the outlier trim.
    #[test]
    fn zr_06_v1_retarget_matches_the_classic_algorithm() {
        // Fewer than two entries: difficulty one.
        assert_eq!(next_difficulty_v1(&[5], &[1], 120), 1);
        // A short window takes no cut: (work * T + span - 1) / span.
        let timestamps = [0_u64, 60, 120, 180];
        let cumulative = [10_u128, 20, 30, 40];
        // Work 30 over a 180 second span at T = 120.
        assert_eq!(next_difficulty_v1(&timestamps, &cumulative, 120), 20);
        // Rounding up: work 30 over span 179 at T = 120 is 3600 / 179.
        let skewed = [0_u64, 60, 120, 179];
        assert_eq!(
            next_difficulty_v1(&skewed, &cumulative, 120),
            3600_u64.div_ceil(179)
        );
        // A full 720 entry window trims 60 from each sorted end.
        let full: Vec<u64> = (0..720_u64).map(|i| i * 120).collect();
        let work: Vec<u128> = (0..720_u128).map(|i| i * 1_000).collect();
        // cut_begin = (720 - 600 + 1) / 2 = 60, cut_end = 660.
        let expected = ((659 - 60) * 1_000 * 120 + (659 - 60) * 120 - 1) / ((659 - 60) * 120);
        assert_eq!(next_difficulty_v1(&full, &work, 120), expected as u64);
        // The lag: entries beyond 720 are ignored.
        let mut lagged = full.clone();
        lagged.extend((0..15).map(|_| u64::MAX));
        let mut lagged_work = work.clone();
        lagged_work.extend((0..15).map(|_| u128::MAX));
        assert_eq!(
            next_difficulty_v1(&lagged, &lagged_work, 120),
            expected as u64
        );

        // The store gates the algorithm by the next block version.
        let store = NodeStore::in_memory().unwrap();
        for height in 0..10_u64 {
            let mut record = crate::storage::BlockRecord::new(height, [height as u8 + 1; 32]);
            record.timestamp = 1_000 + height * 60;
            record.cumulative_difficulty = u128::from(height + 1) * 100;
            store.commit_block(&record).unwrap();
        }
        let metas = store.meta_range(1, 9).unwrap();
        let ts: Vec<u64> = metas.iter().map(|meta| meta.timestamp).collect();
        let cd: Vec<u128> = metas
            .iter()
            .map(|meta| meta.cumulative_difficulty)
            .collect();
        assert_eq!(
            next_difficulty_for_store(&store, None, 1).unwrap(),
            next_difficulty_v1(&ts, &cd, 120)
        );
        assert_eq!(
            next_difficulty_for_store(&store, None, 2).unwrap(),
            next_difficulty(&ts, &cd, 120)
        );
        assert_eq!(next_block_version(&store, Network::Mainnet).unwrap(), 1);
    }
}
