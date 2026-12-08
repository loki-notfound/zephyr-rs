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

impl TransactionType {
    /// Source and destination assets of this conversion.
    #[must_use]
    pub const fn assets(self) -> (Asset, Asset) {
        match self {
            Self::MintStable => (Asset::Zph, Asset::Zsd),
            Self::RedeemStable => (Asset::Zsd, Asset::Zph),
            Self::MintReserve => (Asset::Zph, Asset::Zrs),
            Self::RedeemReserve => (Asset::Zrs, Asset::Zph),
            Self::MintYield => (Asset::Zsd, Asset::Zys),
            Self::RedeemYield => (Asset::Zys, Asset::Zsd),
        }
    }

    /// Resolve a typed asset pair, matching `get_tx_type`.
    #[must_use]
    pub const fn from_asset_pair(source: Asset, destination: Asset) -> Option<Self> {
        match (source, destination) {
            (Asset::Zph, Asset::Zsd) => Some(Self::MintStable),
            (Asset::Zsd, Asset::Zph) => Some(Self::RedeemStable),
            (Asset::Zph, Asset::Zrs) => Some(Self::MintReserve),
            (Asset::Zrs, Asset::Zph) => Some(Self::RedeemReserve),
            (Asset::Zsd, Asset::Zys) => Some(Self::MintYield),
            (Asset::Zys, Asset::Zsd) => Some(Self::RedeemYield),
            _ => None,
        }
    }

    /// All six conversion directions.
    pub const ALL: [Self; 6] = [
        Self::MintStable,
        Self::RedeemStable,
        Self::MintReserve,
        Self::RedeemReserve,
        Self::MintYield,
        Self::RedeemYield,
    ];
}

/// The quantised conversion rate `rate_128` used by `genRctSimple` to scale
/// destination commitment masks and by `verRctSemanticsSimple2` to check
/// `amount_minted == amount_burnt * rate / COIN`.
///
/// Returns `None` when the pricing record lacks the required price. The
/// destination amount for a burnt amount is always
/// `burnt * rate / COIN`, which equals the matching `zeph_to_*` helper.
#[must_use]
pub fn conversion_rate(
    tx_type: TransactionType,
    pr: &PricingRecord,
    hf_version: u8,
) -> Option<u64> {
    let coin_squared = u128::from(COIN) * u128::from(COIN);
    let v5 = hf_version >= HF_VERSION_V5;
    let rate = match tx_type {
        TransactionType::MintStable => {
            let exchange = u128::from(pr.stable.max(pr.stable_ma));
            let rate = coin_squared.checked_div(exchange)?;
            rate - if v5 { rate / 1000 } else { (rate * 2) / 100 }
        }
        TransactionType::RedeemStable => {
            let exchange = u128::from(pr.stable.min(pr.stable_ma));
            exchange
                - if v5 {
                    exchange / 1000
                } else {
                    (exchange * 2) / 100
                }
        }
        TransactionType::MintReserve => {
            let price = u128::from(pr.reserve.max(pr.reserve_ma));
            let rate = coin_squared.checked_div(price)?;
            rate - if v5 { rate / 100 } else { 0 }
        }
        TransactionType::RedeemReserve => {
            let price = u128::from(pr.reserve.min(pr.reserve_ma));
            price - if v5 { price / 100 } else { (price * 2) / 100 }
        }
        TransactionType::MintYield => {
            let rate = coin_squared.checked_div(u128::from(pr.yield_price))?;
            rate - rate / 1000
        }
        TransactionType::RedeemYield => {
            let price = u128::from(pr.yield_price);
            price - price / 1000
        }
    };
    let rate = quantise(rate);
    if rate == 0 {
        return None;
    }
    u64::try_from(rate).ok()
}

/// Convert a burnt source amount into the minted destination amount for a
/// conversion type, dispatching to the matching `cryptonote_tx_utils` helper.
#[must_use]
pub fn converted_amount(
    tx_type: TransactionType,
    amount: u64,
    pr: &PricingRecord,
    hf_version: u8,
) -> u64 {
    match tx_type {
        TransactionType::MintStable => zeph_to_zephusd(amount, pr, hf_version),
        TransactionType::RedeemStable => zephusd_to_zeph(amount, pr, hf_version),
        TransactionType::MintReserve => zeph_to_zephrsv(amount, pr, hf_version),
        TransactionType::RedeemReserve => zephrsv_to_zeph(amount, pr, hf_version),
        TransactionType::MintYield => zephusd_to_zyield(amount, pr),
        TransactionType::RedeemYield => zyield_to_zephusd(amount, pr),
    }
}

/// `PRICING_RECORD_VALID_BLOCKS` from `cryptonote_config.h`.
pub const PRICING_RECORD_VALID_BLOCKS: u64 = 10;

/// `tx_pr_height_valid`.
///
/// The C++ helper evaluates `current_height - PRICING_RECORD_VALID_BLOCKS`
/// in `uint64_t`. Below height ten that subtraction wraps to a value larger
/// than any `pr_height`, so the reference rejects every conversion there.
/// A saturating subtraction would instead accept them and fork from C++;
/// `checked_sub` reproduces the wrapped comparison without overflowing.
#[must_use]
pub fn tx_pr_height_valid(current_height: u64, pr_height: u64) -> bool {
    if pr_height >= current_height {
        return false;
    }
    match current_height.checked_sub(PRICING_RECORD_VALID_BLOCKS) {
        Some(oldest) => oldest <= pr_height,
        None => false,
    }
}

/// Multiply `amount` by `rate` and divide by `COIN` exactly like the HF11
/// C++ conversion helpers.
///
/// `boost::multiprecision::uint128_t` is unchecked, so `amount_128 *
/// rate_128` wraps modulo `2^128` before the division and only the trailing
/// `> UINT64_MAX` guard maps a result to zero. `ZEPH-CSB-001` documents this
/// wrap and fixes it only from a future HF12; live HF11 consensus (and
/// therefore this function) must keep it. Returning zero on a `u128`
/// overflow instead, as an earlier revision did, rejects conversions the
/// reference accepts.
fn scaled_amount(amount: u128, rate: u128) -> u64 {
    to_u64(amount.wrapping_mul(rate) / u128::from(COIN))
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

    // `int128_t` in Boost is a signed magnitude type with a 128 bit
    // magnitude and unchecked overflow. `assets` is non-negative here, so
    // `assets * pr.spot` is the magnitude product modulo `2^128`, which a
    // two's complement `i128` cannot hold above `2^127`.
    let assets_spot = (assets as u128).wrapping_mul(u128::from(pr.spot));
    if assets != 0 && assets_spot == 0 {
        return Err(DjedError::Arithmetic("error calculating assets"));
    }
    // With no liabilities the C++ code assigns
    // `std::numeric_limits<int128_t>::infinity()` to both ratios. Boost
    // integer types have no infinity and return zero
    // (`cpp_int/limits.hpp`), so both ratios are zero and the per type
    // checks below still run: MINT_STABLE and REDEEM_RESERVE are rejected,
    // MINT_RESERVE is allowed by the stable coin threshold, and
    // REDEEM_STABLE only needs non-zero assets.
    let (ratio_spot, ratio_ma) = if liabilities == 0 {
        (0_u128, 0_u128)
    } else {
        let ratio_spot = assets_spot / liabilities as u128;
        // `(uint64_t)reserve_ratio_spot` keeps the low 64 bits.
        let ratio_ma = u128::from(moving_average_reserve_ratio(history, ratio_spot as u64));
        (ratio_spot, ratio_ma)
    };
    match tx_type {
        TransactionType::MintStable => {
            if ratio_spot < u128::from(RESERVE_RATIO_MIN) {
                return Err(DjedError::Arithmetic(
                    "spot reserve ratio below minimum 4.0",
                ));
            }
            if ratio_ma < u128::from(RESERVE_RATIO_MIN) {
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
            if ratio_spot >= u128::from(RESERVE_RATIO_MAX) {
                return Err(DjedError::Arithmetic(
                    "spot reserve ratio above maximum 8.0",
                ));
            }
            if ratio_ma >= u128::from(RESERVE_RATIO_MAX) {
                return Err(DjedError::Arithmetic("MA reserve ratio above maximum 8.0"));
            }
            Ok(())
        }
        TransactionType::RedeemReserve => {
            if ratio_spot < u128::from(RESERVE_RATIO_MIN) {
                return Err(DjedError::Arithmetic(
                    "spot reserve ratio below minimum 4.0",
                ));
            }
            if ratio_ma < u128::from(RESERVE_RATIO_MIN) {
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

#[cfg(test)]
mod rate_tests {
    use super::*;

    fn record() -> PricingRecord {
        PricingRecord {
            spot: 2_500_000_000_000,
            moving_average: 2_400_000_000_000,
            stable: 400_000_000_000,
            stable_ma: 410_000_000_000,
            reserve: 1_300_000_000_000,
            reserve_ma: 1_250_000_000_000,
            reserve_ratio: 5_000_000_000_000,
            reserve_ratio_ma: 5_000_000_000_000,
            yield_price: 1_050_000_000_000,
            timestamp: 1,
            signature: [0_u8; 64],
        }
    }

    #[test]
    fn rate_matches_every_conversion_helper() {
        let pr = record();
        for tx_type in TransactionType::ALL {
            let rate = conversion_rate(tx_type, &pr, HF_VERSION_V6).expect("rate");
            assert_eq!(rate % PRICE_QUANTUM, 0);
            for amount in [COIN, 7 * COIN, 123_400_000_000, 100_000_000] {
                let minted = converted_amount(tx_type, amount, &pr, HF_VERSION_V6);
                let expected = u128::from(amount) * u128::from(rate) / u128::from(COIN);
                assert_eq!(u128::from(minted), expected, "{tx_type:?}");
                // Four decimal amounts convert exactly, as verRctSemanticsSimple2 demands.
                assert_eq!(u128::from(amount) * u128::from(rate) % u128::from(COIN), 0);
            }
            let (source, destination) = tx_type.assets();
            assert_eq!(
                TransactionType::from_asset_pair(source, destination),
                Some(tx_type)
            );
        }
    }

    #[test]
    fn missing_prices_have_no_rate() {
        let mut pr = record();
        pr.stable = 0;
        pr.stable_ma = 0;
        assert_eq!(
            conversion_rate(TransactionType::MintStable, &pr, HF_VERSION_V6),
            None
        );
        assert_eq!(
            conversion_rate(TransactionType::RedeemStable, &pr, HF_VERSION_V6),
            None
        );
    }
}
