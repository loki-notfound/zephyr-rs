//! HF11 consensus parity and arithmetic hardening for the Djed helpers.
//!
//! The `ZEPH-CSB-*` findings in zephyr-security-benchmark are HF12 gated:
//! live HF11 consensus keeps the C++ wrap and truncation behavior, so the
//! Rust port must reproduce it bit for bit rather than "fix" it. These tests
//! pin that behavior with the HF11 values the benchmark measured on the C++
//! binary, together with two parity bugs found during the audit.

use zephyr_djed::{
    reserve_ratio_satisfied, tx_pr_height_valid, zeph_to_asset_fee, zeph_to_zephrsv,
    zeph_to_zephusd, zephusd_to_zyield, CirculatingSupply, TransactionType, COIN,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::{HF_VERSION_V11, HF_VERSION_V5};

/// `ZEPH-CSB-001` HF11 vector from `tests/test_zeph_csb001.cpp`: with every
/// price at one atomic unit, the `uint128_t` product wraps and the C++ helper
/// returns 686,536,625,392 instead of zero. An overflow guard here would
/// reject a conversion the live network accepts.
#[test]
fn zeph_csb_001_hf11_conversions_keep_the_uint128_wrap() {
    // floor(2^128 / d) + 1. No divisor here is a power of two, so
    // floor(2^128 / d) == floor((2^128 - 1) / d).
    let two128 = |divisor: u128| -> u64 { (u128::MAX / divisor + 1) as u64 };
    let amount_usd = two128(999_000_000_000_000_000_000_000);
    let amount_rsv = two128(990_000_000_000_000_000_000_000);
    let amount_fee = two128(1_000_000_000_000_000_000_000_000);
    // The C++ test derives the amounts from this formula (its comment quotes
    // slightly different literals; the computed values are these).
    assert_eq!(amount_usd, 340_622_989_910_850);
    assert_eq!(amount_rsv, 343_719_562_546_403);
    assert_eq!(amount_fee, 340_282_366_920_939);

    let pr = PricingRecord {
        stable: 1,
        stable_ma: 1,
        reserve: 1,
        reserve_ma: 1,
        yield_price: 1,
        ..PricingRecord::default()
    };
    // Values measured on the C++ binary (`usd`, `zys`) and reproduced with an
    // independent arbitrary precision model (`rsv`, `fee`).
    assert_eq!(
        zeph_to_zephusd(amount_usd, &pr, HF_VERSION_V11),
        686_536_625_392
    );
    assert_eq!(zephusd_to_zyield(amount_usd, &pr), 686_536_625_392);
    assert_eq!(
        zeph_to_zephrsv(amount_rsv, &pr, HF_VERSION_V11),
        506_536_625_392
    );
    assert_eq!(zeph_to_asset_fee(amount_fee, 1), 536_536_625_392);
}

/// The normal regime is unchanged: no wrap, exact quantised conversion.
#[test]
fn normal_conversions_are_unchanged() {
    let pr = PricingRecord {
        stable: 2_500_000_000_000,
        stable_ma: 2_400_000_000_000,
        reserve: 1_250_000_000_000,
        reserve_ma: 1_200_000_000_000,
        yield_price: 1_050_000_000_000,
        ..PricingRecord::default()
    };
    // rate = COIN^2 / 2.5e12 = 4e11, minus 0.1% fee, quantised.
    assert_eq!(
        zeph_to_zephusd(100 * COIN, &pr, HF_VERSION_V11),
        39_960_000_000_000
    );
}

/// `tx_pr_height_valid` evaluates `current_height - 10` in `uint64_t`; below
/// height ten it wraps and rejects every reference. A saturating version
/// accepted them and diverged from C++.
#[test]
fn tx_pr_height_valid_matches_the_wrapping_reference() {
    for current in 0..10_u64 {
        for pr_height in 0..=current {
            assert!(
                !tx_pr_height_valid(current, pr_height),
                "{current} {pr_height}"
            );
        }
    }
    assert!(tx_pr_height_valid(10, 0));
    assert!(tx_pr_height_valid(11, 1));
    assert!(!tx_pr_height_valid(11, 0));
    assert!(!tx_pr_height_valid(11, 11));
    assert!(tx_pr_height_valid(u64::MAX, u64::MAX - 1));
    assert!(!tx_pr_height_valid(u64::MAX, 0));
}

fn full_record() -> PricingRecord {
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

/// With zero liabilities the C++ HF5+ branch assigns
/// `numeric_limits<int128_t>::infinity()`, which is zero for Boost integers.
/// MINT_STABLE and REDEEM_RESERVE therefore fail the 4.0 floor, while the
/// Rust port used to return early and accept them.
#[test]
fn zero_liabilities_follow_the_boost_infinity_rule() {
    let supply = CirculatingSupply {
        zeph: 1_000 * COIN,
        stables: 0,
        reserves: 500 * COIN,
        yield_coins: 0,
        yield_reserve: 0,
    };
    let pr = full_record();
    for hf in [HF_VERSION_V5, HF_VERSION_V11] {
        let check = |tx_type| reserve_ratio_satisfied(&supply, &[], &pr, tx_type, 0, 0, 0, hf);
        assert!(check(TransactionType::MintStable).is_err());
        assert!(check(TransactionType::RedeemReserve).is_err());
        assert!(check(TransactionType::MintReserve).is_ok());
        assert!(check(TransactionType::RedeemStable).is_ok());
        assert!(check(TransactionType::MintYield).is_ok());
        assert!(check(TransactionType::RedeemYield).is_ok());
    }
}

/// `assets * spot` above `2^127` overflowed the two's complement `i128` (a
/// panic in debug builds). Boost's signed magnitude `int128_t` holds the full
/// 128 bit magnitude, so the ratio is a very large positive number.
#[test]
fn reserve_ratio_product_above_2_pow_127_does_not_panic() {
    let supply = CirculatingSupply {
        zeph: u64::MAX,
        stables: 1_000 * COIN,
        reserves: 500 * COIN,
        yield_coins: 0,
        yield_reserve: 0,
    };
    let pr = PricingRecord {
        spot: u64::MAX,
        ..full_record()
    };
    let check =
        |tx_type| reserve_ratio_satisfied(&supply, &[], &pr, tx_type, 0, 0, 0, HF_VERSION_V11);
    // The spot ratio is huge: it trips the 8.0 cap for MINT_RESERVE. With no
    // 719 block history the moving average is zero, so the 4.0 floor rejects
    // MINT_STABLE and REDEEM_RESERVE through the MA check. None may panic.
    assert!(check(TransactionType::MintReserve).is_err());
    assert!(check(TransactionType::RedeemStable).is_ok());
    assert!(check(TransactionType::MintStable).is_err());
    assert!(check(TransactionType::RedeemReserve).is_err());
}

/// `ZEPH-CSB-002` HF11 vector: 720 prices of `10^17` overflow the C++
/// `uint64_t` sum; HF11 returns the wrapped 23,138,566,359,540,000.
#[test]
fn zeph_csb_002_hf11_moving_average_keeps_the_uint64_wrap() {
    let history = vec![
        PricingRecord {
            spot: 100_000_000_000_000_000,
            ..PricingRecord::default()
        };
        zephyr_djed::MOVING_AVERAGE_WINDOW
    ];
    assert_eq!(
        zephyr_djed::moving_average_price(&history, 100_000_000_000_000_000),
        23_138_566_359_540_000
    );
}

/// `ZEPH-CSB-003` HF11 vector: a spot reserve ratio of `2^64 + 10^12` is cast
/// to `uint64_t` before the moving average, so it counts as `1.0x` and the
/// 720 block average of a `3.0x` history becomes `2.99722x`.
#[test]
fn zeph_csb_003_hf11_reserve_ratio_keeps_the_uint64_truncation() {
    let supply = CirculatingSupply {
        zeph: 9_223_372_536_854_775_808,
        stables: 1,
        reserves: 1,
        yield_coins: 0,
        yield_reserve: 0,
    };
    let pr = PricingRecord {
        spot: 2,
        ..full_record()
    };
    let history = vec![
        PricingRecord {
            reserve_ratio: 3 * COIN,
            ..full_record()
        };
        zephyr_djed::MOVING_AVERAGE_WINDOW
    ];
    let info = zephyr_djed::reserve_info(&supply, &pr, &history, HF_VERSION_V11);
    assert_eq!(info.reserve_ratio_ma, 2_997_222_220_000_f64 / COIN as f64);
}
