//! Djed conversion policy, fees, and block reward accounting.
//!
//! Every function in this module mirrors a function in
//! `../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp`. The goal
//! is atomic-unit parity, including fee basis, worst-rate selection, and
//! truncation order.

use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::{HF_VERSION_V5, HF_VERSION_V6};
use zephyr_primitives::{Asset, COIN};

use crate::math::{
    moving_average_reserve_ratio, quantise, to_u64, CirculatingSupply, DjedError, PRICE_QUANTUM,
    RESERVE_MINT_STABLE_THRESHOLD, RESERVE_RATIO_MAX, RESERVE_RATIO_MIN,
};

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

impl TransactionType {
    /// Resolve the conversion type for a source and destination asset pair,
    /// matching `get_tx_type`. Both current and legacy tickers are accepted.
    #[must_use]
    pub fn from_assets(source: &str, destination: &str) -> Option<Self> {
        match (Asset::parse_any(source), Asset::parse_any(destination)) {
            (Some(Asset::Zph), Some(Asset::Zsd)) => Some(Self::MintStable),
            (Some(Asset::Zsd), Some(Asset::Zph)) => Some(Self::RedeemStable),
            (Some(Asset::Zph), Some(Asset::Zrs)) => Some(Self::MintReserve),
            (Some(Asset::Zrs), Some(Asset::Zph)) => Some(Self::RedeemReserve),
            (Some(Asset::Zsd), Some(Asset::Zys)) => Some(Self::MintYield),
            (Some(Asset::Zys), Some(Asset::Zsd)) => Some(Self::RedeemYield),
            _ => None,
        }
    }
}

/// `tx_pr_height_valid`.
#[must_use]
pub fn tx_pr_height_valid(current_height: u64, pr_height: u64) -> bool {
    if pr_height >= current_height {
        return false;
    }
    !(current_height - 10 > pr_height)
}

/// Multiply `amount` by `rate` and divide by `COIN`, returning zero when the
/// intermediate product would overflow `u128`. This mirrors the C++ overflow
/// guards while keeping the arithmetic checked.
fn scaled_amount(amount: u128, rate: u128) -> u64 {
    match amount.checked_mul(rate) {
        Some(product) => to_u64(product / u128::from(COIN)),
        None => 0,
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
    scaled_amount(u128::from(amount), rate)
}

/// `zephrsv_to_zeph`.
#[must_use]
pub fn zephrsv_to_zeph(amount: u64, pr: &PricingRecord, hf_version: u8) -> u64 {
    let mut price = u128::from(pr.reserve.min(pr.reserve_ma));
    let fee = if hf_version >= HF_VERSION_V5 {
        price / 100
    } else {
        (price * 2) / 100
    };
    price -= fee;
    price -= price % u128::from(PRICE_QUANTUM);
    to_u64(u128::from(amount) * price / u128::from(COIN))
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
    scaled_amount(u128::from(amount), rate)
}

/// `zephusd_to_zeph`.
#[must_use]
pub fn zephusd_to_zeph(amount: u64, pr: &PricingRecord, hf_version: u8) -> u64 {
    let mut exchange = u128::from(pr.stable.min(pr.stable_ma));
    if exchange == 0 {
        return 0;
    }
    let fee = if hf_version >= HF_VERSION_V5 {
        exchange / 1000
    } else {
        (exchange * 2) / 100
    };
    exchange -= fee;
    exchange -= exchange % u128::from(PRICE_QUANTUM);
    to_u64(u128::from(amount) * exchange / u128::from(COIN))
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
    scaled_amount(u128::from(amount), rate)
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
    scaled_amount(u128::from(zeph_fee), rate)
}

/// `asset_to_zeph_fee`.
#[must_use]
pub fn asset_to_zeph_fee(asset_fee: u64, exchange_rate: u64) -> u64 {
    to_u64(u128::from(asset_fee) * u128::from(exchange_rate) / u128::from(COIN))
}

/// `get_fee_in_zeph_equivalent`.
#[must_use]
pub fn fee_in_zeph_equivalent(
    fee_asset: &str,
    fee_amount: u64,
    pr: &PricingRecord,
    hf_version: u8,
) -> u64 {
    match Asset::parse_any(fee_asset) {
        Some(Asset::Zph) | None => fee_amount,
        Some(Asset::Zsd) => {
            if pr.has_missing_rates(hf_version) {
                fee_amount
            } else {
                asset_to_zeph_fee(fee_amount, pr.stable_ma)
            }
        }
        Some(Asset::Zrs) => {
            if pr.has_missing_rates(hf_version) {
                fee_amount
            } else {
                asset_to_zeph_fee(fee_amount, pr.reserve_ma)
            }
        }
        Some(Asset::Zys) => {
            if pr.has_missing_rates(hf_version) {
                fee_amount
            } else {
                let fee_in_zsd = asset_to_zeph_fee(fee_amount, pr.yield_price);
                asset_to_zeph_fee(fee_in_zsd, pr.stable_ma)
            }
        }
    }
}

/// `get_fee_in_asset_equivalent`.
#[must_use]
pub fn fee_in_asset_equivalent(
    to_asset_type: &str,
    fee_amount: u64,
    pr: &PricingRecord,
    hf_version: u8,
) -> u64 {
    match Asset::parse_any(to_asset_type) {
        Some(Asset::Zph) | None => fee_amount,
        Some(Asset::Zsd) => {
            if pr.has_missing_rates(hf_version) {
                fee_amount
            } else {
                zeph_to_asset_fee(fee_amount, pr.stable_ma)
            }
        }
        Some(Asset::Zrs) => {
            if pr.has_missing_rates(hf_version) {
                fee_amount
            } else {
                zeph_to_asset_fee(fee_amount, pr.reserve_ma)
            }
        }
        Some(Asset::Zys) => {
            if pr.has_missing_rates(hf_version) {
                fee_amount
            } else {
                let fee_in_zsd = zeph_to_asset_fee(fee_amount, pr.stable_ma);
                zeph_to_asset_fee(fee_in_zsd, pr.yield_price)
            }
        }
    }
}

/// `get_governance_reward`.
#[must_use]
pub fn governance_reward(base_reward: u64) -> u64 {
    base_reward / 20
}

/// `get_reserve_reward`.
#[must_use]
pub fn reserve_reward(base_reward: u64, hf_version: u8) -> u64 {
    if hf_version >= HF_VERSION_V6 {
        (u128::from(base_reward) * 3 / 10) as u64
    } else {
        base_reward / 5
    }
}

/// `get_zeph_yield_reward`.
#[must_use]
pub fn zeph_yield_reward(base_reward: u64) -> u64 {
    base_reward / 20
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
    let (zeph, stables, reserves) = crate::math::circulating_asset_amounts(supply);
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
