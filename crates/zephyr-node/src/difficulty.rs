//! Difficulty and block weight policy ported from the C++ reference.
//!
//! The functions here mirror three read-only helpers used by
//! `core_rpc_server::on_get_info`:
//!
//! - `next_difficulty_v2` from
//!   `../reference/zephyr/src/cryptonote_basic/difficulty.cpp`, the LWMA
//!   retarget used from hard fork 2 onward,
//! - `epee::misc_utils::median`, the even-size averaging rule used for the
//!   short term block weight window,
//! - `Blockchain::update_next_cumulative_weight_limit` for the short chain
//!   branch, i.e. the block weight median and the doubled weight limit.
//!
//! The golden header window in `vectors/devnet_ma_window.json` records the
//! difficulty that the C++ node computed for every captured height, so the
//! retarget is verified block for block by the node parity tests instead of
//! being taken on faith.

use crate::storage::{NodeError, NodeStore};

/// Number of blocks used by the LWMA v2 retarget, `DIFFICULTY_WINDOW_V2`.
pub const DIFFICULTY_WINDOW_V2: usize = 70;
/// Number of blocks used by the short term block weight median,
/// `CRYPTONOTE_REWARD_BLOCKS_WINDOW`.
pub const REWARD_BLOCKS_WINDOW: usize = 100;
/// Size in blocks of the long term block weight window,
/// `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`.
pub const LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE: u64 = 100_000;
/// Block weight that always receives the full reward, from
/// `get_min_block_weight`. The C++ helper returns this single value for every
/// hard fork version.
pub const FULL_REWARD_ZONE: u64 = 300_000;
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
/// at most `DIFFICULTY_WINDOW_V2` entries to the helper; a longer input is
/// truncated to the first 71 entries exactly like `resize(N + 1)`.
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

/// The next block difficulty for the chain stored in `store`.
///
/// This is the single store backed retarget used by the P2P shadow sync, the
/// RPC `get_info` handler, and (through `ValidatorConfig::fixed_difficulty`)
/// the block validator. `fixed` mirrors `zephyrd --fixed-difficulty`. The
/// window is the last `DIFFICULTY_WINDOW_V2` blocks above genesis, exactly
/// like `Blockchain::get_difficulty_for_next_block` on a fresh chain.
pub fn next_difficulty_for_store(store: &NodeStore, fixed: Option<u64>) -> Result<u64, NodeError> {
    if let Some(fixed) = fixed {
        return Ok(fixed);
    }
    let chain_height = store.chain_height()?;
    if chain_height == 0 {
        return Ok(1);
    }
    let offset = chain_height
        .saturating_sub(DIFFICULTY_WINDOW_V2 as u64)
        .max(1);
    if offset >= chain_height {
        return Ok(1);
    }
    let metas = store.meta_range(offset, chain_height - 1)?;
    let timestamps: Vec<u64> = metas.iter().map(|meta| meta.timestamp).collect();
    let cumulative: Vec<u128> = metas
        .iter()
        .map(|meta| meta.cumulative_difficulty)
        .collect();
    Ok(next_difficulty(
        &timestamps,
        &cumulative,
        DIFFICULTY_TARGET_V2,
    ))
}

/// Short term block weight median clamped to the full reward zone.
///
/// This mirrors the `db_height < CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE`
/// branch of `update_next_cumulative_weight_limit`, which is the branch taken
/// by a node that stores fewer than one hundred thousand blocks. The result is
/// never below [`FULL_REWARD_ZONE`].
#[must_use]
pub fn weight_median(weights: &[u64]) -> u64 {
    median(weights).max(FULL_REWARD_ZONE)
}

/// Cumulative block weight limit for the next block, twice the weight median.
#[must_use]
pub fn weight_limit(weights: &[u64]) -> u64 {
    weight_median(weights) * 2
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
        assert_eq!(next_difficulty_for_store(&store, Some(7)).unwrap(), 7);
        assert_eq!(next_difficulty_for_store(&store, None).unwrap(), 1);
    }
}
