//! Djed reserve ratio, moving average, and coin price math.
//!
//! Every function in this module mirrors a function in
//! `../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp` and the
//! pricing record derivation in
//! `../reference/zephyr/src/cryptonote_core/blockchain.cpp`. The goal is
//! atomic-unit parity, including truncation order and quantisation.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::{HF_VERSION_PR_UPDATE, HF_VERSION_V6};
use zephyr_primitives::{Asset, COIN};

use crate::quad::Quad;

/// Number of historical pricing records averaged by the 24 hour moving average.
pub const MOVING_AVERAGE_WINDOW: usize = 719;
/// Divisor used by the moving average, including the current record.
pub const MOVING_AVERAGE_DIVISOR: u64 = 720;
/// Quantisation step applied by every price helper.
pub const PRICE_QUANTUM: u64 = 10_000;
/// Minimum reserve ratio (4.0).
pub const RESERVE_RATIO_MIN: u64 = 4 * COIN;
/// Maximum reserve ratio (8.0).
pub const RESERVE_RATIO_MAX: u64 = 8 * COIN;
/// Reserve coin minting is always allowed below this stable coin supply.
pub const RESERVE_MINT_STABLE_THRESHOLD: u64 = 100 * COIN;
/// Legacy minimum reserve coin price.
pub const RESERVE_COIN_PRICE_MIN: u64 = 500_000_000_000;
/// Legacy minimum yield coin price.
pub const YIELD_COIN_PRICE_MIN: u64 = 1_000_000_000_000;

/// Errors returned by Djed helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DjedError {
    /// A required price was zero.
    #[error("missing oracle rate: {0}")]
    MissingRate(&'static str),
    /// Arithmetic would overflow or divide by zero.
    #[error("invalid Djed arithmetic: {0}")]
    Arithmetic(&'static str),
}

/// Circulating amounts used by the reserve calculations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CirculatingSupply {
    /// Circulating ZPH, or the DJED reserve in legacy naming.
    pub zeph: u64,
    /// Circulating ZSD.
    pub stables: u64,
    /// Circulating ZRS.
    pub reserves: u64,
    /// Circulating ZYS.
    pub yield_coins: u64,
    /// YIELD reserve backing ZYS.
    pub yield_reserve: u64,
}

impl CirculatingSupply {
    /// Build a supply snapshot from `(asset name, amount)` pairs. Both current
    /// and legacy tickers are accepted.
    #[must_use]
    pub fn from_pairs(pairs: &[(&str, u64)]) -> Self {
        let mut supply = Self::default();
        for (name, amount) in pairs {
            match Asset::parse_any(name) {
                Some(Asset::Zph) => supply.zeph = *amount,
                Some(Asset::Zsd) => supply.stables = *amount,
                Some(Asset::Zrs) => supply.reserves = *amount,
                Some(Asset::Zys) => supply.yield_coins = *amount,
                None => {
                    if *name == "DJED" {
                        supply.zeph = *amount;
                    } else if *name == "YIELD" {
                        supply.yield_reserve = *amount;
                    }
                }
            }
        }
        supply
    }
}

/// The full output of `get_reserve_info`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ReserveInfo {
    /// Circulating ZPH.
    pub zeph_reserve: u128,
    /// Circulating ZSD.
    pub num_stables: u128,
    /// Circulating ZRS.
    pub num_reserves: u128,
    /// Assets in atomic USD units.
    pub assets: u128,
    /// Assets using the moving average price.
    pub assets_ma: u128,
    /// Liabilities in atomic USD units.
    pub liabilities: u128,
    /// Assets minus liabilities.
    pub equity: u128,
    /// Moving average equity.
    pub equity_ma: u128,
    /// Spot reserve ratio as a floating point value.
    pub reserve_ratio: f64,
    /// Moving average reserve ratio as a floating point value.
    pub reserve_ratio_ma: f64,
    /// Circulating ZYS.
    pub num_zyield: u128,
    /// YIELD reserve backing ZYS.
    pub zyield_reserve: u128,
}

/// Divide and quantise a 128-bit rate the same way the C++ helpers do.
pub(crate) fn quantise(value: u128) -> u128 {
    value - (value % u128::from(PRICE_QUANTUM))
}

/// Truncate a 128-bit value to `u64`, returning zero on overflow, exactly like
/// the C++ `convert_to<uint64_t>` overflow guards.
pub(crate) fn to_u64(value: u128) -> u64 {
    if value > u128::from(u64::MAX) {
        0
    } else {
        value as u64
    }
}

/// `get_circulating_asset_amounts`.
#[must_use]
pub fn circulating_asset_amounts(supply: &CirculatingSupply) -> (u128, u128, u128) {
    (
        u128::from(supply.zeph),
        u128::from(supply.stables),
        u128::from(supply.reserves),
    )
}

/// `get_reserve_ratio` for an arbitrary oracle price.
#[must_use]
pub fn reserve_ratio(supply: &CirculatingSupply, oracle_price: u64) -> f64 {
    let (zeph, stables, _) = circulating_asset_amounts(supply);
    let assets = zeph * u128::from(oracle_price);
    if assets == 0 && stables == 0 {
        return 0.0;
    }
    if stables == 0 {
        return f64::INFINITY;
    }
    assets as f64 / stables as f64 / COIN as f64
}

/// `get_spot_reserve_ratio`.
#[must_use]
pub fn spot_reserve_ratio(supply: &CirculatingSupply, pr: &PricingRecord) -> f64 {
    reserve_ratio(supply, pr.spot)
}

/// `get_ma_reserve_ratio`.
#[must_use]
pub fn ma_reserve_ratio(supply: &CirculatingSupply, pr: &PricingRecord) -> f64 {
    reserve_ratio(supply, pr.moving_average)
}

/// `get_pr_reserve_ratio`: integer reserve ratio, truncated to the 10,000 step.
#[must_use]
pub fn pr_reserve_ratio(supply: &CirculatingSupply, oracle_price: u64) -> u64 {
    let (zeph, stables, _) = circulating_asset_amounts(supply);
    if stables == 0 {
        return 0;
    }
    let assets = zeph * u128::from(oracle_price);
    let ratio = quantise(assets / stables);
    to_u64(ratio)
}

/// `get_reserve_info`. Implements the legacy float branch for HF3 and HF4 and
/// the integer branch used from HF5 onward.
#[must_use]
pub fn reserve_info(
    supply: &CirculatingSupply,
    pr: &PricingRecord,
    history: &[PricingRecord],
    hf_version: u8,
) -> ReserveInfo {
    let (zeph, stables, reserves) = circulating_asset_amounts(supply);
    let mut info = ReserveInfo {
        zeph_reserve: zeph,
        num_stables: stables,
        num_reserves: reserves,
        ..ReserveInfo::default()
    };

    if hf_version <= HF_VERSION_PR_UPDATE {
        let assets = zeph as f64 * pr.spot as f64;
        let assets_ma = zeph as f64 * pr.moving_average as f64;
        let liabilities = stables as f64;
        if (assets == 0.0 || assets_ma == 0.0) && liabilities == 0.0 {
            return info;
        }
        let ratio = if liabilities == 0.0 {
            f64::INFINITY
        } else {
            assets / liabilities
        };
        let ratio_ma = if liabilities == 0.0 {
            f64::INFINITY
        } else {
            assets_ma / liabilities
        };
        info.assets = (assets / COIN as f64) as u128;
        info.assets_ma = (assets_ma / COIN as f64) as u128;
        info.liabilities = liabilities as u128;
        info.equity = info.assets.saturating_sub(info.liabilities);
        info.equity_ma = info.assets_ma.saturating_sub(info.liabilities);
        info.reserve_ratio = ratio / COIN as f64;
        info.reserve_ratio_ma = ratio_ma / COIN as f64;
        return info;
    }

    info.assets = zeph * u128::from(pr.spot);
    info.liabilities = stables;
    if stables == 0 {
        info.assets /= u128::from(COIN);
        info.equity = info.assets;
        info.equity_ma = 0;
        info.reserve_ratio = 0.0;
        info.reserve_ratio_ma = 0.0;
        info.num_zyield = 0;
        info.zyield_reserve = 0;
        return info;
    }

    let ratio_int = info.assets / stables;
    let ratio_ma_int = moving_average_reserve_ratio(history, ratio_int as u64);
    info.reserve_ratio = ratio_int as f64 / COIN as f64;
    info.reserve_ratio_ma = ratio_ma_int as f64 / COIN as f64;
    info.assets /= u128::from(COIN);
    info.equity = info.assets.saturating_sub(info.liabilities);
    info.assets_ma = 0;
    info.equity_ma = 0;
    if hf_version >= HF_VERSION_V6 {
        info.num_zyield = u128::from(supply.yield_coins);
        info.zyield_reserve = u128::from(supply.yield_reserve);
    }
    info
}

/// Sum the last `MOVING_AVERAGE_WINDOW` records plus `current` and quantise.
fn moving_average(
    history: &[PricingRecord],
    current: u64,
    field: fn(&PricingRecord) -> u64,
) -> u64 {
    if history.len() < MOVING_AVERAGE_WINDOW {
        return 0;
    }
    let first = history.len() - MOVING_AVERAGE_WINDOW;
    let mut sum = 0_u64;
    for record in history[first..].iter().rev() {
        sum = sum.wrapping_add(field(record));
    }
    let mut average = sum.wrapping_add(current) / MOVING_AVERAGE_DIVISOR;
    average -= average % PRICE_QUANTUM;
    average
}

/// `get_moving_average_price`.
#[must_use]
pub fn moving_average_price(history: &[PricingRecord], spot_price: u64) -> u64 {
    moving_average(history, spot_price, |record| record.spot)
}

/// `get_moving_average_stable_coin_price`.
#[must_use]
pub fn moving_average_stable_coin_price(history: &[PricingRecord], stable_price: u64) -> u64 {
    moving_average(history, stable_price, |record| record.stable)
}

/// `get_moving_average_reserve_coin_price`.
#[must_use]
pub fn moving_average_reserve_coin_price(history: &[PricingRecord], reserve_price: u64) -> u64 {
    moving_average(history, reserve_price, |record| record.reserve)
}

/// `get_moving_average_reserve_ratio`.
#[must_use]
pub fn moving_average_reserve_ratio(history: &[PricingRecord], reserve_ratio: u64) -> u64 {
    moving_average(history, reserve_ratio, |record| record.reserve_ratio)
}

/// `get_stable_coin_price`.
///
/// The depeg test `reserve_ratio < 1.0` runs in `cpp_bin_float_quad` in the
/// C++ reference: `assets = zeph * oracle_price`, then `/ num_stables`, then
/// `/ COIN`, each rounded to 113 bits. It is reproduced with [`Quad`]
/// (`ZEPH-RS-04`); an `f64` port rounds `zeph * spot` one atomic unit below
/// `stables * COIN` up to exactly `1.0` and skips the worst case rate. The
/// worst case rate itself is `uint128_t` integer division, as in C++.
#[must_use]
pub fn stable_coin_price(supply: &CirculatingSupply, oracle_price: u64) -> u64 {
    if oracle_price == 0 {
        return 0;
    }
    let rate = quantise(u128::from(COIN) * u128::from(COIN) / u128::from(oracle_price));
    let rate = to_u64(rate);
    let (zeph, stables, _) = circulating_asset_amounts(supply);
    if stables == 0 {
        return rate;
    }
    let assets = Quad::from_u128(zeph).mul(Quad::from_u64(oracle_price));
    let ratio_atomized = assets.div(Quad::from_u128(stables));
    let ratio = ratio_atomized.div(Quad::from_u64(COIN));
    if ratio < Quad::from_u64(1) {
        let worst = quantise(zeph * u128::from(COIN) / stables);
        return to_u64(worst);
    }
    rate
}

/// `get_reserve_coin_price`.
///
/// Every step runs in `cpp_bin_float_quad` in the C++ reference and is
/// reproduced with [`Quad`] (`ZEPH-RS-04`): `liabilities = stables * COIN /
/// exchange_rate`, `equity = zeph - liabilities`, then `equity * COIN /
/// reserves`. The overflow guard compares the quad value against
/// `UINT64_MAX` exactly (an `f64` comparison against `u64::MAX as f64` tests
/// `2^64` instead), and the result is truncated, quantised, and clamped to
/// `price_r_min`.
#[must_use]
pub fn reserve_coin_price(supply: &CirculatingSupply, exchange_rate: u64) -> u64 {
    if exchange_rate == 0 {
        return 0;
    }
    if supply.reserves == 0 {
        return RESERVE_COIN_PRICE_MIN;
    }
    let assets = Quad::from_u64(supply.zeph);
    let liabilities = Quad::from_u64(supply.stables)
        .mul(Quad::from_u64(COIN))
        .div(Quad::from_u64(exchange_rate));
    let equity = assets.sub(liabilities);
    if equity.is_negative() {
        return RESERVE_COIN_PRICE_MIN;
    }
    let price = equity
        .mul(Quad::from_u64(COIN))
        .div(Quad::from_u64(supply.reserves));
    if price > Quad::from_u64(u64::MAX) {
        return 0;
    }
    let price = price.to_u64_truncated();
    (price - price % PRICE_QUANTUM).max(RESERVE_COIN_PRICE_MIN)
}

/// `get_yield_coin_price`.
///
/// `yield_reserve * COIN / yield_coins` runs in `cpp_bin_float_quad` in the
/// C++ reference and is reproduced with [`Quad`] (`ZEPH-RS-04`), with the
/// exact `> UINT64_MAX` guard.
///
/// Unlike [`reserve_coin_price`], the C++ helper does not clamp the
/// quantised result to `price_y_min`; `price_y_min` is only returned when
/// either supply is zero. The audit suggestion to add the clamp was checked
/// against `cryptonote_tx_utils.cpp` and rejected: adding it would fork from
/// the reference whenever the yield price falls below 1.0.
#[must_use]
pub fn yield_coin_price(supply: &CirculatingSupply) -> u64 {
    if supply.yield_reserve == 0 || supply.yield_coins == 0 {
        return YIELD_COIN_PRICE_MIN;
    }
    let price = Quad::from_u64(supply.yield_reserve)
        .mul(Quad::from_u64(COIN))
        .div(Quad::from_u64(supply.yield_coins));
    if price > Quad::from_u64(u64::MAX) {
        return 0;
    }
    let price = price.to_u64_truncated();
    price - (price % PRICE_QUANTUM)
}
