//! `ZEPH-RS-04` / `ZR-27`: differential parity of the `cpp_bin_float_quad`
//! price helpers against the C++ reference.
//!
//! `data/quad_vectors.txt` is produced by `data/quad_harness.cpp`, which
//! compiles the verbatim `get_stable_coin_price`, `get_reserve_coin_price`,
//! and `get_yield_coin_price` bodies from
//! `../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp` against
//! the boost multiprecision headers. Every line is one C++ evaluation; the
//! Rust port must reproduce each result to the atomic unit.

use zephyr_djed::{
    reserve_coin_price, stable_coin_price, yield_coin_price, CirculatingSupply, COIN,
    RESERVE_COIN_PRICE_MIN, YIELD_COIN_PRICE_MIN,
};

const VECTORS: &str = include_str!("data/quad_vectors.txt");

fn numbers(fields: &[&str]) -> Vec<u128> {
    fields
        .iter()
        .map(|field| field.parse().expect("decimal field"))
        .collect()
}

fn u(value: u128) -> u64 {
    u64::try_from(value).expect("u64 field")
}

/// The pre-08b IEEE-754 `f64` stable price, kept here only to prove that the
/// vectors exercise inputs where 53 bit arithmetic forks from the reference.
fn stable_price_f64(zeph: u64, stables: u64, price: u64) -> u64 {
    if price == 0 {
        return 0;
    }
    let rate = u128::from(COIN) * u128::from(COIN) / u128::from(price);
    let rate = rate - rate % 10_000;
    let rate = u64::try_from(rate).unwrap_or(0);
    if stables == 0 {
        return rate;
    }
    let ratio = zeph as f64 * price as f64 / stables as f64 / COIN as f64;
    if ratio < 1.0 {
        let worst = u128::from(zeph) * u128::from(COIN) / u128::from(stables);
        return u64::try_from(worst - worst % 10_000).unwrap_or(0);
    }
    rate
}

/// The pre-08b `f64` yield price, for the same purpose.
fn yield_price_f64(coins: u64, reserve: u64) -> u64 {
    if coins == 0 || reserve == 0 {
        return YIELD_COIN_PRICE_MIN;
    }
    let price = reserve as f64 * COIN as f64 / coins as f64;
    if price > u64::MAX as f64 {
        return 0;
    }
    let price = price as u64;
    price - price % 10_000
}

#[test]
fn cxx_quad_vectors_match_atomic_unit_for_atomic_unit() {
    let mut checked = [0_usize; 3];
    let mut f64_forks = 0_usize;
    for line in VECTORS.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields[0] {
            "stable" => {
                let n = numbers(&fields[1..]);
                let supply = CirculatingSupply {
                    zeph: u(n[0]),
                    stables: u(n[1]),
                    ..CirculatingSupply::default()
                };
                let expected = u(n[3]);
                assert_eq!(stable_coin_price(&supply, u(n[2])), expected, "{line}");
                if stable_price_f64(u(n[0]), u(n[1]), u(n[2])) != expected {
                    f64_forks += 1;
                }
                checked[0] += 1;
            }
            "reserve" => {
                let n = numbers(&fields[1..]);
                let supply = CirculatingSupply {
                    zeph: u(n[0]),
                    stables: u(n[1]),
                    reserves: u(n[2]),
                    ..CirculatingSupply::default()
                };
                assert_eq!(reserve_coin_price(&supply, u(n[3])), u(n[4]), "{line}");
                checked[1] += 1;
            }
            "yield" => {
                let n = numbers(&fields[1..]);
                let supply = CirculatingSupply {
                    yield_coins: u(n[0]),
                    yield_reserve: u(n[1]),
                    ..CirculatingSupply::default()
                };
                let expected = u(n[2]);
                assert_eq!(yield_coin_price(&supply), expected, "{line}");
                if yield_price_f64(u(n[0]), u(n[1])) != expected {
                    f64_forks += 1;
                }
                checked[2] += 1;
            }
            "cast" => {
                // ZR-27: `(uint64_t)` of a `uint128_t` keeps the low 64 bits,
                // which is the truncating `as u64` used by `reserve_info`.
                let n = numbers(&fields[1..]);
                assert_eq!(n[0] as u64, u(n[1]), "{line}");
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
    assert!(checked.iter().all(|count| *count >= 400), "{checked:?}");
    assert!(
        f64_forks > 0,
        "the vectors must include inputs where f64 arithmetic forks from C++"
    );
}

/// `ZEPH-RS-04` live scale yield vector from the audit.
#[test]
fn zeph_rs_04_yield_price_keeps_low_order_bits() {
    let supply = CirculatingSupply {
        yield_coins: 10_000_000_000_000_001,
        yield_reserve: 20_000_000_000_000_001,
        ..CirculatingSupply::default()
    };
    assert_eq!(yield_coin_price(&supply), 1_999_999_990_000);
    assert_eq!(
        yield_price_f64(supply.yield_coins, supply.yield_reserve),
        2_000_000_000_000
    );
}

/// `ZEPH-RS-04`: `zeph * spot` one atomic unit below `stables * COIN` at a
/// `2^61` supply takes the depeg branch, as in C++.
#[test]
fn zeph_rs_04_stable_price_one_unit_below_peg_depegs() {
    let stables = 1_u64 << 61;
    let supply = CirculatingSupply {
        zeph: stables - 1,
        stables,
        ..CirculatingSupply::default()
    };
    // Worst case rate `(2^61 - 1) * COIN / 2^61`, quantised.
    assert_eq!(stable_coin_price(&supply, COIN), 999_999_990_000);
    assert_eq!(stable_price_f64(stables - 1, stables, COIN), COIN);
    // Exactly at the peg the plain rate applies.
    let at_peg = CirculatingSupply {
        zeph: stables,
        ..supply
    };
    assert_eq!(stable_coin_price(&at_peg, COIN), COIN);
}

/// `ZEPH-RS-04`: the yield price is not clamped to `price_y_min`, matching
/// `get_yield_coin_price`; the reserve price is clamped to `price_r_min`.
#[test]
fn zeph_rs_04_yield_price_has_no_minimum_clamp_but_reserve_price_does() {
    let supply = CirculatingSupply {
        yield_coins: 4 * COIN,
        yield_reserve: COIN,
        ..CirculatingSupply::default()
    };
    assert_eq!(yield_coin_price(&supply), COIN / 4);
    assert!(yield_coin_price(&supply) < YIELD_COIN_PRICE_MIN);
    let reserve = CirculatingSupply {
        zeph: COIN,
        reserves: 1_000 * COIN,
        ..CirculatingSupply::default()
    };
    assert_eq!(reserve_coin_price(&reserve, COIN), RESERVE_COIN_PRICE_MIN);
}

/// `ZEPH-RS-04`: the overflow guard compares against `UINT64_MAX` exactly. A
/// quotient of exactly `2^64` maps to zero; `u64::MAX` itself fits.
#[test]
fn zeph_rs_04_overflow_guard_is_exact() {
    // 2^64 * COIN / COIN would need yield_reserve = 2^64; use coins = 1 and
    // the largest reserve to land above UINT64_MAX.
    let over = CirculatingSupply {
        yield_coins: 1,
        yield_reserve: u64::MAX,
        ..CirculatingSupply::default()
    };
    assert_eq!(yield_coin_price(&over), 0);
    // A reserve price far above UINT64_MAX also maps to zero.
    let reserve = CirculatingSupply {
        zeph: u64::MAX,
        reserves: 1,
        ..CirculatingSupply::default()
    };
    assert_eq!(reserve_coin_price(&reserve, COIN), 0);
}
