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

    let target = target_seconds as i64;
    let adjust = 0.998_f64;
    // `N * (N + 1) / 2` is integer arithmetic in the C++ helper before the
    // value is widened into a double.
    let k = ((n * (n + 1)) / 2) as f64;

    let mut lwma = 0.0_f64;
    let mut sum_inverse_difficulty = 0.0_f64;
    for i in 1..=n {
        let mut solve_time = timestamps[i] as i64 - timestamps[i - 1] as i64;
        solve_time = solve_time.min(target * 7).max(-7 * target);
        let difficulty = cumulative[i].wrapping_sub(cumulative[i - 1]) as u64;
        lwma += (solve_time * i as i64) as f64 / k;
        sum_inverse_difficulty += 1.0 / difficulty as f64;
    }

    if (lwma.round() as i64) < target / 20 {
        lwma = (target / 20) as f64;
    }

    let harmonic_mean = n as f64 / sum_inverse_difficulty * adjust;
    let next = harmonic_mean * target as f64 / lwma;
    next as u64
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
