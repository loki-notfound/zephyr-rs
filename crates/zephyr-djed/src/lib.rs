//! Djed reserve math and conversion policy for Zephyr Protocol.
//!
//! Every function in this crate mirrors a function in
//! `../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp`. The goal
//! is atomic-unit parity, including truncation order and quantisation.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod conversion;
mod math;
mod quad;

pub use conversion::{
    asset_to_zeph_fee, conversion_rate, converted_amount, fee_in_asset_equivalent,
    fee_in_zeph_equivalent, governance_reward, reserve_ratio_satisfied, reserve_reward,
    tx_pr_height_valid, zeph_to_asset_fee, zeph_to_zephrsv, zeph_to_zephusd, zeph_yield_reward,
    zephrsv_to_zeph, zephusd_to_zeph, zephusd_to_zyield, zyield_to_zephusd, TransactionType,
};
pub use math::{
    circulating_asset_amounts, ma_reserve_ratio, moving_average_price,
    moving_average_reserve_coin_price, moving_average_reserve_ratio,
    moving_average_stable_coin_price, pr_reserve_ratio, reserve_coin_price, reserve_info,
    reserve_ratio, spot_reserve_ratio, stable_coin_price, yield_coin_price, CirculatingSupply,
    DjedError, ReserveInfo, MOVING_AVERAGE_DIVISOR, MOVING_AVERAGE_WINDOW, PRICE_QUANTUM,
    RESERVE_COIN_PRICE_MIN, RESERVE_MINT_STABLE_THRESHOLD, RESERVE_RATIO_MAX, RESERVE_RATIO_MIN,
    YIELD_COIN_PRICE_MIN,
};
pub use zephyr_primitives::COIN;
