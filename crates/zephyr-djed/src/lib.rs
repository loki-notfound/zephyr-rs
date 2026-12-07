//! Djed reserve math for Zephyr Protocol.
//!
//! Every function in this crate mirrors a function in
//! `../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp`. The goal
//! is atomic-unit parity, including truncation order and quantisation.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::{HF_VERSION_PR_UPDATE, HF_VERSION_V5, HF_VERSION_V6};
use zephyr_primitives::{Asset, COIN};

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

/// A conversion direction recognised by the reference code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionType {
    /// ZPH to ZSD.
    MintStable,
    /// ZSD to ZPH.
    RedeemStable,
    /// ZPH to ZRS.
    MintReserve,
    /// ZRS to ZPH.
    RedeemReserve,
    /// ZSD to ZYS.
    MintYield,
    /// ZYS to ZSD.
    RedeemYield,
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
fn quantise(value: u128) -> u128 {
    value - (value % u128::from(PRICE_QUANTUM))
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
    let ratio = assets / stables;
    let ratio = ratio - (ratio % u128::from(PRICE_QUANTUM));
    if ratio > u128::from(u64::MAX) {
        0
    } else {
        ratio as u64
    }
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

fn to_u64(value: u128) -> u64 {
    if value > u128::from(u64::MAX) {
        0
    } else {
        value as u64
    }
}

/// `zeph_to_zephrsv`.
#[must_use]
pub fn zeph_to_zephrsv(amount: u64, pr: &PricingRecord, hf_version: u8) -> u64 {
    let price = pr.reserve.max(pr.reserve_ma);
    if price == 0 {
        return 0;
    }
    let mut rate = u128::from(COIN) * u128::from(COIN) / u128::from(price);
    let fee = if hf_version >= HF_VERSION_V5 {
        rate / 100
    } else {
        0
    };
    rate -= fee;
    rate = quantise(rate);
    to_u64(u128::from(amount) * rate / u128::from(COIN))
}

/// `zephrsv_to_zeph`.
#[must_use]
pub fn zephrsv_to_zeph(amount: u64, pr: &PricingRecord, hf_version: u8) -> u64 {
    let price = pr.reserve.min(pr.reserve_ma);
    if price == 0 {
        return 0;
    }
    let mut rate = u128::from(COIN) * u128::from(COIN) / u128::from(price);
    let fee = if hf_version >= HF_VERSION_V5 {
        rate / 100
    } else {
        (rate * 2) / 100
    };
    rate -= fee;
    rate = quantise(rate);
    to_u64(u128::from(amount) * rate / u128::from(COIN))
}

/// `zeph_to_zephusd`.
#[must_use]
pub fn zeph_to_zephusd(amount: u64, pr: &PricingRecord, hf_version: u8) -> u64 {
    let exchange = pr.stable.max(pr.stable_ma);
    if exchange == 0 {
        return 0;
    }
    let mut rate = u128::from(COIN) * u128::from(COIN) / u128::from(exchange);
    let fee = if hf_version >= HF_VERSION_V5 {
        rate / 1000
    } else {
        (rate * 2) / 100
    };
    rate -= fee;
    rate = quantise(rate);
    to_u64(u128::from(amount) * rate / u128::from(COIN))
}

/// `zephusd_to_zeph`.
#[must_use]
pub fn zephusd_to_zeph(amount: u64, pr: &PricingRecord, hf_version: u8) -> u64 {
    let mut exchange = pr.stable.min(pr.stable_ma);
    if exchange == 0 {
        return 0;
    }
    let fee = if hf_version >= HF_VERSION_V5 {
        exchange / 1000
    } else {
        (exchange * 2) / 100
    };
    exchange -= fee;
    exchange -= exchange % PRICE_QUANTUM;
    to_u64(u128::from(amount) * u128::from(exchange) / u128::from(COIN))
}

/// `zephusd_to_zyield`.
#[must_use]
pub fn zephusd_to_zyield(amount: u64, pr: &PricingRecord) -> u64 {
    if pr.yield_price == 0 {
        return 0;
    }
    let mut rate = u128::from(COIN) * u128::from(COIN) / u128::from(pr.yield_price);
    rate -= rate / 1000;
    rate = quantise(rate);
    to_u64(u128::from(amount) * rate / u128::from(COIN))
}

/// `zyield_to_zephusd`.
#[must_use]
pub fn zyield_to_zephusd(amount: u64, pr: &PricingRecord) -> u64 {
    let mut price = pr.yield_price;
    if price == 0 {
        return 0;
    }
    price -= price / 1000;
    price -= price % PRICE_QUANTUM;
    to_u64(u128::from(amount) * u128::from(price) / u128::from(COIN))
}

/// `zeph_to_asset_fee`.
#[must_use]
pub fn zeph_to_asset_fee(zeph_fee: u64, exchange_rate: u64) -> u64 {
    if exchange_rate == 0 {
        return 0;
    }
    let mut rate = u128::from(COIN) * u128::from(COIN) / u128::from(exchange_rate);
    rate = quantise(rate);
    to_u64(u128::from(zeph_fee) * rate / u128::from(COIN))
}

/// `asset_to_zeph_fee`.
#[must_use]
pub fn asset_to_zeph_fee(asset_fee: u64, exchange_rate: u64) -> u64 {
    to_u64(u128::from(asset_fee) * u128::from(exchange_rate) / u128::from(COIN))
}

/// `get_stable_coin_price`.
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
    let assets = zeph as f64 * oracle_price as f64;
    let ratio = assets / stables as f64 / COIN as f64;
    if ratio < 1.0 {
        let worst = quantise(u128::from(supply.zeph) * u128::from(COIN) / stables);
        return to_u64(worst);
    }
    rate
}

/// `get_reserve_coin_price`.
#[must_use]
pub fn reserve_coin_price(supply: &CirculatingSupply, exchange_rate: u64) -> u64 {
    if exchange_rate == 0 {
        return 0;
    }
    if supply.reserves == 0 {
        return RESERVE_COIN_PRICE_MIN;
    }
    let assets = supply.zeph as f64;
    let liabilities = supply.stables as f64 * COIN as f64 / exchange_rate as f64;
    let equity = assets - liabilities;
    if equity < 0.0 {
        return RESERVE_COIN_PRICE_MIN;
    }
    let price = equity * COIN as f64 / supply.reserves as f64;
    if price > u64::MAX as f64 {
        return 0;
    }
    let price = (price as u64) - (price as u64 % PRICE_QUANTUM);
    price.max(RESERVE_COIN_PRICE_MIN)
}

/// `get_yield_coin_price`.
#[must_use]
pub fn yield_coin_price(supply: &CirculatingSupply) -> u64 {
    if supply.yield_reserve == 0 || supply.yield_coins == 0 {
        return YIELD_COIN_PRICE_MIN;
    }
    let reserve = supply.yield_reserve as f64 * COIN as f64;
    let price = reserve / supply.yield_coins as f64;
    if price > u64::MAX as f64 {
        return 0;
    }
    let price = price as u64;
    price - (price % PRICE_QUANTUM)
}

/// `tx_pr_height_valid`.
#[must_use]
pub fn tx_pr_height_valid(current_height: u64, pr_height: u64) -> bool {
    if pr_height >= current_height {
        return false;
    }
    !(current_height - 10 > pr_height)
}

/// `reserve_ratio_satisfied`, including the HF5 integer branch and the legacy
/// floating point branch.
#[allow(clippy::too_many_arguments)]
pub fn reserve_ratio_satisfied(
    supply: &CirculatingSupply,
    history: &[PricingRecord],
    pr: &PricingRecord,
    tx_type: TransactionType,
    tally_zeph: i128,
    tally_stables: i128,
    tally_reserves: i128,
    hf_version: u8,
) -> Result<(), DjedError> {
    if pr.has_missing_rates(hf_version) {
        return Err(DjedError::MissingRate("pricing record is missing rates"));
    }
    if matches!(
        tx_type,
        TransactionType::MintYield | TransactionType::RedeemYield
    ) {
        return Ok(());
    }
    let (zeph, stables, reserves) = circulating_asset_amounts(supply);
    if zeph == 0 {
        if tx_type == TransactionType::MintReserve {
            return Ok(());
        }
        return Err(DjedError::Arithmetic("no ZPH in the reserve"));
    }

    if hf_version >= HF_VERSION_V5 {
        reserve_ratio_satisfied_integer(
            zeph,
            stables,
            reserves,
            history,
            pr,
            tx_type,
            tally_zeph,
            tally_stables,
            tally_reserves,
        )
    } else {
        reserve_ratio_satisfied_legacy(
            zeph,
            stables,
            reserves,
            pr,
            tx_type,
            tally_zeph,
            tally_stables,
            tally_reserves,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn reserve_ratio_satisfied_integer(
    zeph: u128,
    stables: u128,
    reserves: u128,
    history: &[PricingRecord],
    pr: &PricingRecord,
    tx_type: TransactionType,
    tally_zeph: i128,
    tally_stables: i128,
    tally_reserves: i128,
) -> Result<(), DjedError> {
    let assets =
        i128::try_from(zeph).map_err(|_| DjedError::Arithmetic("assets overflow"))? + tally_zeph;
    if assets < 0 {
        return Err(DjedError::Arithmetic("ZPH reserve would be negative"));
    }
    let liabilities = i128::try_from(stables)
        .map_err(|_| DjedError::Arithmetic("liabilities overflow"))?
        + tally_stables;
    if liabilities < 0 {
        return Err(DjedError::Arithmetic("liabilities would be negative"));
    }
    let total_reserves = i128::try_from(reserves)
        .map_err(|_| DjedError::Arithmetic("reserves overflow"))?
        + tally_reserves;
    if total_reserves < 0 {
        return Err(DjedError::Arithmetic(
            "total reserve coins would be negative",
        ));
    }
    if assets == 0 && liabilities == 0 {
        return Err(DjedError::Arithmetic(
            "assets and liabilities are both zero",
        ));
    }

    let assets_spot = assets * i128::from(pr.spot);
    if assets != 0 && assets_spot == 0 {
        return Err(DjedError::Arithmetic("error calculating assets"));
    }
    if liabilities == 0 {
        return Ok(());
    }
    let ratio_spot = assets_spot / liabilities;
    let ratio_ma = i128::from(moving_average_reserve_ratio(history, ratio_spot as u64));
    if ratio_spot < 0 || ratio_ma < 0 {
        return Err(DjedError::Arithmetic("reserve ratio would be negative"));
    }
    match tx_type {
        TransactionType::MintStable => {
            if ratio_spot < i128::from(RESERVE_RATIO_MIN) {
                return Err(DjedError::Arithmetic(
                    "spot reserve ratio below minimum 4.0",
                ));
            }
            if ratio_ma < i128::from(RESERVE_RATIO_MIN) {
                return Err(DjedError::Arithmetic("MA reserve ratio below minimum 4.0"));
            }
            Ok(())
        }
        TransactionType::RedeemStable => {
            if assets == 0 {
                return Err(DjedError::Arithmetic("assets are zero"));
            }
            Ok(())
        }
        TransactionType::MintReserve => {
            if liabilities < i128::from(RESERVE_MINT_STABLE_THRESHOLD) {
                return Ok(());
            }
            if ratio_spot >= i128::from(RESERVE_RATIO_MAX) {
                return Err(DjedError::Arithmetic(
                    "spot reserve ratio above maximum 8.0",
                ));
            }
            if ratio_ma >= i128::from(RESERVE_RATIO_MAX) {
                return Err(DjedError::Arithmetic("MA reserve ratio above maximum 8.0"));
            }
            Ok(())
        }
        TransactionType::RedeemReserve => {
            if ratio_spot < i128::from(RESERVE_RATIO_MIN) {
                return Err(DjedError::Arithmetic(
                    "spot reserve ratio below minimum 4.0",
                ));
            }
            if ratio_ma < i128::from(RESERVE_RATIO_MIN) {
                return Err(DjedError::Arithmetic("MA reserve ratio below minimum 4.0"));
            }
            Ok(())
        }
        TransactionType::MintYield | TransactionType::RedeemYield => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn reserve_ratio_satisfied_legacy(
    zeph: u128,
    stables: u128,
    reserves: u128,
    pr: &PricingRecord,
    tx_type: TransactionType,
    tally_zeph: i128,
    tally_stables: i128,
    tally_reserves: i128,
) -> Result<(), DjedError> {
    let assets = zeph as f64 + tally_zeph as f64;
    if assets < 0.0 {
        return Err(DjedError::Arithmetic("ZPH reserve would be negative"));
    }
    let liabilities = stables as f64 + tally_stables as f64;
    if liabilities < 0.0 {
        return Err(DjedError::Arithmetic("liabilities would be negative"));
    }
    let total_reserves = reserves as f64 + tally_reserves as f64;
    if total_reserves < 0.0 {
        return Err(DjedError::Arithmetic(
            "total reserve coins would be negative",
        ));
    }
    if assets == 0.0 && liabilities == 0.0 {
        return Err(DjedError::Arithmetic(
            "assets and liabilities are both zero",
        ));
    }
    let assets_spot = assets * pr.spot as f64;
    let assets_ma = assets * pr.moving_average as f64;
    if assets != 0.0 && (assets_spot == 0.0 || assets_ma == 0.0) {
        return Err(DjedError::Arithmetic("error calculating assets"));
    }
    let ratio_spot = assets_spot / liabilities / COIN as f64;
    let ratio_ma = assets_ma / liabilities / COIN as f64;
    if ratio_spot.is_nan() || ratio_ma.is_nan() {
        return Err(DjedError::Arithmetic("error calculating reserve ratio"));
    }
    if ratio_spot < 0.0 || ratio_ma < 0.0 {
        return Err(DjedError::Arithmetic("reserve ratio would be negative"));
    }
    match tx_type {
        TransactionType::MintStable => {
            if ratio_spot < 4.0 || ratio_ma < 4.0 {
                return Err(DjedError::Arithmetic("reserve ratio below minimum 4.0"));
            }
            Ok(())
        }
        TransactionType::RedeemStable => {
            if assets == 0.0 {
                return Err(DjedError::Arithmetic("assets are zero"));
            }
            Ok(())
        }
        TransactionType::MintReserve => {
            if liabilities < RESERVE_MINT_STABLE_THRESHOLD as f64 {
                return Ok(());
            }
            if ratio_spot >= 8.0 || ratio_ma >= 8.0 {
                return Err(DjedError::Arithmetic("reserve ratio above maximum 8.0"));
            }
            Ok(())
        }
        TransactionType::RedeemReserve => {
            if ratio_spot < 4.0 || ratio_ma < 4.0 {
                return Err(DjedError::Arithmetic("reserve ratio below minimum 4.0"));
            }
            Ok(())
        }
        TransactionType::MintYield | TransactionType::RedeemYield => Ok(()),
    }
}
