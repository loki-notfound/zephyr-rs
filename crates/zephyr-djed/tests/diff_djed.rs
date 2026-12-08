//! Self-verifying differential and property tests for the Djed math and
//! conversion crate.
//!
//! The differential tests replay golden vectors captured from a live
//! `zephyrd` RPC and from the read-only C++ reference tree. The property tests
//! prove the helpers never panic on extreme inputs, remain monotonic in
//! amount, and that conversion fees never increase output.

use std::path::PathBuf;

use serde::Deserialize;
use zephyr_djed::{
    asset_to_zeph_fee, fee_in_asset_equivalent, fee_in_zeph_equivalent, governance_reward,
    ma_reserve_ratio, moving_average_price, moving_average_reserve_coin_price,
    moving_average_reserve_ratio, moving_average_stable_coin_price, pr_reserve_ratio,
    reserve_coin_price, reserve_info, reserve_ratio, reserve_ratio_satisfied, reserve_reward,
    spot_reserve_ratio, stable_coin_price, yield_coin_price, zeph_to_asset_fee, zeph_to_zephrsv,
    zeph_to_zephusd, zeph_yield_reward, zephrsv_to_zeph, zephusd_to_zeph, zephusd_to_zyield,
    zyield_to_zephusd, CirculatingSupply, TransactionType, COIN, RESERVE_RATIO_MAX,
    RESERVE_RATIO_MIN,
};
use zephyr_oracle::PricingRecord;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

fn load_json<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = vectors_dir().join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Golden vector types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DjedFile {
    scenarios: Vec<DjedScenario>,
}

#[derive(Deserialize)]
struct DjedScenario {
    #[allow(dead_code)]
    name: String,
    hf_version: u8,
    amount: u64,
    fee_exchange_rate: u64,
    pricing_record: PricingRecord,
    supply: CirculatingSupply,
    #[serde(default)]
    history: History,
    expected: Expectations,
}

#[derive(Default, Deserialize)]
struct History {
    #[serde(default)]
    spot: Vec<u64>,
    #[serde(default)]
    stable: Vec<u64>,
    #[serde(default)]
    reserve: Vec<u64>,
    #[serde(default)]
    reserve_ratio: Vec<u64>,
}

impl History {
    fn records(&self) -> Vec<PricingRecord> {
        let len = self
            .spot
            .len()
            .max(self.stable.len())
            .max(self.reserve.len())
            .max(self.reserve_ratio.len());
        (0..len)
            .map(|index| PricingRecord {
                spot: self.spot.get(index).copied().unwrap_or(0),
                stable: self.stable.get(index).copied().unwrap_or(0),
                reserve: self.reserve.get(index).copied().unwrap_or(0),
                reserve_ratio: self.reserve_ratio.get(index).copied().unwrap_or(0),
                ..PricingRecord::default()
            })
            .collect()
    }
}

#[derive(Default, Deserialize)]
struct Expectations {
    moving_average_price: Option<u64>,
    moving_average_stable: Option<u64>,
    moving_average_reserve: Option<u64>,
    moving_average_reserve_ratio: Option<u64>,
    zeph_to_zephrsv: Option<u64>,
    zephrsv_to_zeph: Option<u64>,
    zeph_to_zephusd: Option<u64>,
    zephusd_to_zeph: Option<u64>,
    zephusd_to_zyield: Option<u64>,
    zyield_to_zephusd: Option<u64>,
    zeph_to_asset_fee: Option<u64>,
    asset_to_zeph_fee: Option<u64>,
    pr_reserve_ratio: Option<u64>,
    spot_reserve_ratio: Option<f64>,
    ma_reserve_ratio: Option<f64>,
}

#[derive(Deserialize)]
struct MaWindowFile {
    start_height: u64,
    end_height: u64,
    headers: Vec<Header>,
    reserve_info: ReserveInfoSnapshot,
}

#[derive(Deserialize)]
struct Header {
    height: u64,
    pricing_record: PricingRecord,
}

#[derive(Deserialize)]
struct ReserveInfoSnapshot {
    hf_version: u8,
    zeph_reserve: String,
    num_stables: String,
    num_reserves: String,
    num_zyield: String,
    zyield_reserve: String,
    assets: String,
    liabilities: String,
    equity: String,
    reserve_ratio: String,
    pr: PricingRecord,
}

fn parse_u128(value: &str) -> u128 {
    value
        .parse()
        .unwrap_or_else(|_| panic!("invalid decimal integer: {value}"))
}

fn parse_u64(value: &str) -> u64 {
    u64::try_from(parse_u128(value)).unwrap_or_else(|_| panic!("does not fit u64: {value}"))
}

fn close_enough(expected: f64, actual: f64) -> bool {
    if expected == actual {
        return true;
    }
    let scale = expected.abs().max(actual.abs()).max(1.0);
    (expected - actual).abs() <= scale * 1e-12
}

// ---------------------------------------------------------------------------
// Differential tests
// ---------------------------------------------------------------------------

#[test]
fn djed_scenarios_match_golden_vectors() {
    let file: DjedFile = load_json("djed_vectors.json");
    assert!(!file.scenarios.is_empty());

    for scenario in &file.scenarios {
        let history = scenario.history.records();
        let pr = &scenario.pricing_record;
        let supply = &scenario.supply;
        let expected = &scenario.expected;

        check_u64(
            "moving_average_price",
            &scenario.name,
            expected.moving_average_price,
            moving_average_price(&history, pr.spot),
        );
        check_u64(
            "moving_average_stable",
            &scenario.name,
            expected.moving_average_stable,
            moving_average_stable_coin_price(&history, pr.stable),
        );
        check_u64(
            "moving_average_reserve",
            &scenario.name,
            expected.moving_average_reserve,
            moving_average_reserve_coin_price(&history, pr.reserve),
        );
        check_u64(
            "moving_average_reserve_ratio",
            &scenario.name,
            expected.moving_average_reserve_ratio,
            moving_average_reserve_ratio(&history, pr.reserve_ratio),
        );
        check_u64(
            "zeph_to_zephrsv",
            &scenario.name,
            expected.zeph_to_zephrsv,
            zeph_to_zephrsv(scenario.amount, pr, scenario.hf_version),
        );
        check_u64(
            "zephrsv_to_zeph",
            &scenario.name,
            expected.zephrsv_to_zeph,
            zephrsv_to_zeph(scenario.amount, pr, scenario.hf_version),
        );
        check_u64(
            "zeph_to_zephusd",
            &scenario.name,
            expected.zeph_to_zephusd,
            zeph_to_zephusd(scenario.amount, pr, scenario.hf_version),
        );
        check_u64(
            "zephusd_to_zeph",
            &scenario.name,
            expected.zephusd_to_zeph,
            zephusd_to_zeph(scenario.amount, pr, scenario.hf_version),
        );
        check_u64(
            "zephusd_to_zyield",
            &scenario.name,
            expected.zephusd_to_zyield,
            zephusd_to_zyield(scenario.amount, pr),
        );
        check_u64(
            "zyield_to_zephusd",
            &scenario.name,
            expected.zyield_to_zephusd,
            zyield_to_zephusd(scenario.amount, pr),
        );
        check_u64(
            "zeph_to_asset_fee",
            &scenario.name,
            expected.zeph_to_asset_fee,
            zeph_to_asset_fee(scenario.amount, scenario.fee_exchange_rate),
        );
        check_u64(
            "asset_to_zeph_fee",
            &scenario.name,
            expected.asset_to_zeph_fee,
            asset_to_zeph_fee(scenario.amount, scenario.fee_exchange_rate),
        );
        check_u64(
            "pr_reserve_ratio",
            &scenario.name,
            expected.pr_reserve_ratio,
            pr_reserve_ratio(supply, pr.spot),
        );

        if let Some(ratio) = expected.spot_reserve_ratio {
            assert!(
                close_enough(ratio, spot_reserve_ratio(supply, pr)),
                "spot_reserve_ratio mismatch for {}: expected {ratio}, got {}",
                scenario.name,
                spot_reserve_ratio(supply, pr)
            );
        }
        if let Some(ratio) = expected.ma_reserve_ratio {
            assert!(
                close_enough(ratio, ma_reserve_ratio(supply, pr)),
                "ma_reserve_ratio mismatch for {}: expected {ratio}, got {}",
                scenario.name,
                ma_reserve_ratio(supply, pr)
            );
        }
    }
}

fn check_u64(field: &str, scenario: &str, expected: Option<u64>, actual: u64) {
    if let Some(expected) = expected {
        assert_eq!(
            expected, actual,
            "{field} mismatch for {scenario}: expected {expected}, got {actual}"
        );
    }
}

#[test]
fn moving_average_window_replays_golden() {
    let window: MaWindowFile = load_json("devnet_ma_window.json");
    assert_eq!(window.headers.len(), 900);
    assert_eq!(window.start_height, window.headers[0].height);
    assert_eq!(
        window.end_height,
        window.headers[window.headers.len() - 1].height
    );

    let mut checked = 0;
    for index in 719..window.headers.len() {
        let header = &window.headers[index];
        let history: Vec<PricingRecord> = window.headers[..index]
            .iter()
            .map(|item| item.pricing_record.clone())
            .collect();
        let pr = &header.pricing_record;
        assert_eq!(
            moving_average_price(&history, pr.spot),
            pr.moving_average,
            "spot MA mismatch at height {}",
            header.height
        );
        assert_eq!(
            moving_average_stable_coin_price(&history, pr.stable),
            pr.stable_ma,
            "stable MA mismatch at height {}",
            header.height
        );
        assert_eq!(
            moving_average_reserve_coin_price(&history, pr.reserve),
            pr.reserve_ma,
            "reserve MA mismatch at height {}",
            header.height
        );
        assert_eq!(
            moving_average_reserve_ratio(&history, pr.reserve_ratio),
            pr.reserve_ratio_ma,
            "reserve ratio MA mismatch at height {}",
            header.height
        );
        checked += 1;
    }
    assert!(checked >= 181, "expected a full 719 record replay window");
}

#[test]
fn reserve_info_snapshot_replays_golden() {
    let window: MaWindowFile = load_json("devnet_ma_window.json");
    let snapshot = &window.reserve_info;
    let supply = CirculatingSupply {
        zeph: parse_u64(&snapshot.zeph_reserve),
        stables: parse_u64(&snapshot.num_stables),
        reserves: parse_u64(&snapshot.num_reserves),
        yield_coins: parse_u64(&snapshot.num_zyield),
        yield_reserve: parse_u64(&snapshot.zyield_reserve),
    };

    let info = reserve_info(&supply, &snapshot.pr, &[], snapshot.hf_version);

    assert_eq!(info.zeph_reserve, u128::from(supply.zeph));
    assert_eq!(info.num_stables, u128::from(supply.stables));
    assert_eq!(info.num_reserves, u128::from(supply.reserves));
    assert_eq!(info.assets, parse_u128(&snapshot.assets));
    assert_eq!(info.liabilities, parse_u128(&snapshot.liabilities));
    assert_eq!(info.equity, parse_u128(&snapshot.equity));
    assert_eq!(info.num_zyield, u128::from(supply.yield_coins));
    assert_eq!(info.zyield_reserve, u128::from(supply.yield_reserve));

    let expected_ratio: f64 = snapshot
        .reserve_ratio
        .parse()
        .expect("reserve ratio must be a float");
    assert!(
        (info.reserve_ratio - expected_ratio).abs() < 1e-6,
        "reserve ratio mismatch: {} vs {expected_ratio}",
        info.reserve_ratio
    );
    // The snapshot RPC reports the moving average from a live history that is
    // not captured here, so only the spot ratio is reproduced exactly.
    assert_eq!(info.reserve_ratio_ma, 0.0);
}

#[test]
fn reserve_ratio_boundaries_are_exact() {
    // ZPH and stable supply chosen so that `ratio = zeph * spot / stables`
    // lands exactly on the 4.0 and 8.0 boundaries when `spot == COIN`.
    let min_supply = CirculatingSupply {
        zeph: 4 * COIN,
        stables: COIN,
        ..CirculatingSupply::default()
    };
    let max_supply = CirculatingSupply {
        zeph: 800 * COIN,
        stables: 100 * COIN,
        ..CirculatingSupply::default()
    };

    // A full 719 record history at the minimum ratio keeps the moving average
    // at or above 4.0, so the spot boundary decides the 4.0 checks. A zero
    // history keeps the moving average below 8.0, so the spot boundary decides
    // the 8.0 checks.
    let min_history = full_history(4 * COIN);
    let max_history = full_history(0);
    let hf_version = 5;

    let at_min = record_with_spot(COIN);
    let below_min = record_with_spot(COIN - 1);
    assert_eq!(pr_reserve_ratio(&min_supply, COIN), RESERVE_RATIO_MIN);
    assert!(pr_reserve_ratio(&min_supply, COIN - 1) < RESERVE_RATIO_MIN);
    assert!(reserve_ratio_satisfied(
        &min_supply,
        &min_history,
        &at_min,
        TransactionType::MintStable,
        0,
        0,
        0,
        hf_version,
    )
    .is_ok());
    assert!(reserve_ratio_satisfied(
        &min_supply,
        &min_history,
        &below_min,
        TransactionType::MintStable,
        0,
        0,
        0,
        hf_version,
    )
    .is_err());

    // Redeeming reserve coins requires the ratio to stay at or above 4.0.
    assert!(reserve_ratio_satisfied(
        &min_supply,
        &min_history,
        &at_min,
        TransactionType::RedeemReserve,
        0,
        0,
        0,
        hf_version,
    )
    .is_ok());
    assert!(reserve_ratio_satisfied(
        &min_supply,
        &min_history,
        &below_min,
        TransactionType::RedeemReserve,
        0,
        0,
        0,
        hf_version,
    )
    .is_err());

    // Minting reserve coins is rejected at or above 8.0 and allowed below it.
    let at_max = record_with_spot(COIN);
    let below_max = record_with_spot(COIN - 1);
    assert_eq!(pr_reserve_ratio(&max_supply, COIN), RESERVE_RATIO_MAX);
    assert!(pr_reserve_ratio(&max_supply, COIN - 1) < RESERVE_RATIO_MAX);
    assert!(reserve_ratio_satisfied(
        &max_supply,
        &max_history,
        &at_max,
        TransactionType::MintReserve,
        0,
        0,
        0,
        hf_version,
    )
    .is_err());
    assert!(reserve_ratio_satisfied(
        &max_supply,
        &max_history,
        &below_max,
        TransactionType::MintReserve,
        0,
        0,
        0,
        hf_version,
    )
    .is_ok());
}

#[test]
fn extreme_inputs_never_panic() {
    // The u128 product inside `asset_to_zeph_fee` and the inverted rate inside
    // `zeph_to_zephrsv` are the two paths most likely to overflow; both must
    // degrade to zero instead of panicking.
    assert_eq!(asset_to_zeph_fee(u64::MAX, u64::MAX), 0);

    let tiny_price = PricingRecord {
        reserve: 1,
        reserve_ma: 1,
        ..PricingRecord::default()
    };
    assert_eq!(zeph_to_zephrsv(u64::MAX, &tiny_price, 11), 0);
    assert_eq!(zeph_to_zephusd(u64::MAX, &tiny_price, 11), 0);
    assert_eq!(zeph_to_asset_fee(u64::MAX, 1), 0);
}

#[test]
fn block_reward_split_matches_reference() {
    // get_governance_reward: 5% of the base reward.
    assert_eq!(governance_reward(1_000_000), 50_000);
    // get_zeph_yield_reward: 5% of the base reward.
    assert_eq!(zeph_yield_reward(1_000_000), 50_000);
    // get_reserve_reward: 20% before HF6, 30% from HF6 onward.
    assert_eq!(reserve_reward(1_000_000, 5), 200_000);
    assert_eq!(reserve_reward(1_000_000, 6), 300_000);
}

#[test]
fn fee_equivalent_conversion_is_consistent() {
    let pr = realistic_pr();
    // A ZPH fee is already in ZPH units.
    assert_eq!(fee_in_zeph_equivalent("ZPH", 1_000_000, &pr, 11), 1_000_000);
    // A ZSD fee converts through the stable moving average.
    assert_eq!(
        fee_in_zeph_equivalent("ZSD", 1_000_000, &pr, 11),
        asset_to_zeph_fee(1_000_000, pr.stable_ma)
    );
    // A ZRS fee converts through the reserve moving average.
    assert_eq!(
        fee_in_zeph_equivalent("ZRS", 1_000_000, &pr, 11),
        asset_to_zeph_fee(1_000_000, pr.reserve_ma)
    );
    // A ZYS fee converts to ZSD and then to ZPH.
    assert_eq!(
        fee_in_zeph_equivalent("ZYS", 1_000_000, &pr, 11),
        asset_to_zeph_fee(asset_to_zeph_fee(1_000_000, pr.yield_price), pr.stable_ma)
    );
    // A ZPH destination keeps the fee unchanged.
    assert_eq!(
        fee_in_asset_equivalent("ZPH", 1_000_000, &pr, 11),
        1_000_000
    );
    // A ZYS destination converts ZPH to ZSD and then to ZYS.
    assert_eq!(
        fee_in_asset_equivalent("ZYS", 1_000_000, &pr, 11),
        zeph_to_asset_fee(zeph_to_asset_fee(1_000_000, pr.stable_ma), pr.yield_price)
    );
}

fn full_history(reserve_ratio: u64) -> Vec<PricingRecord> {
    (0..719)
        .map(|_| PricingRecord {
            reserve_ratio,
            ..PricingRecord::default()
        })
        .collect()
}

fn record_with_spot(spot: u64) -> PricingRecord {
    PricingRecord {
        spot,
        moving_average: spot,
        stable: COIN,
        stable_ma: COIN,
        reserve: COIN,
        reserve_ma: COIN,
        reserve_ratio: RESERVE_RATIO_MIN,
        reserve_ratio_ma: RESERVE_RATIO_MIN,
        yield_price: COIN,
        ..PricingRecord::default()
    }
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

proptest::proptest! {
    #[test]
    fn no_panic_on_extreme_inputs(
        pr in arb_pricing_record(),
        amount in 0u64..=u64::MAX,
        hf in 4u8..=11u8,
    ) {
        let _ = zeph_to_zephrsv(amount, &pr, hf);
        let _ = zephrsv_to_zeph(amount, &pr, hf);
        let _ = zeph_to_zephusd(amount, &pr, hf);
        let _ = zephusd_to_zeph(amount, &pr, hf);
        let _ = zephusd_to_zyield(amount, &pr);
        let _ = zyield_to_zephusd(amount, &pr);
        let _ = zeph_to_asset_fee(amount, amount);
        let _ = asset_to_zeph_fee(amount, amount);

        let supply = CirculatingSupply {
            zeph: amount,
            stables: amount,
            reserves: amount,
            yield_coins: amount,
            yield_reserve: amount,
        };
        let _ = stable_coin_price(&supply, amount);
        let _ = reserve_coin_price(&supply, amount);
        let _ = yield_coin_price(&supply);
        let _ = pr_reserve_ratio(&supply, amount);
        let _ = reserve_ratio(&supply, amount);
        let _ = reserve_info(&supply, &pr, &[], hf);
    }

    #[test]
    fn conversions_are_monotonic_in_amount(
        a in 0u64..=1_000_000_000_000_000_000u64,
        b in 0u64..=1_000_000_000_000_000_000u64,
        hf in 4u8..=11u8,
    ) {
        let pr = realistic_pr();
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        assert!(zeph_to_zephrsv(lo, &pr, hf) <= zeph_to_zephrsv(hi, &pr, hf));
        assert!(zephrsv_to_zeph(lo, &pr, hf) <= zephrsv_to_zeph(hi, &pr, hf));
        assert!(zeph_to_zephusd(lo, &pr, hf) <= zeph_to_zephusd(hi, &pr, hf));
        assert!(zephusd_to_zeph(lo, &pr, hf) <= zephusd_to_zeph(hi, &pr, hf));
        assert!(zephusd_to_zyield(lo, &pr) <= zephusd_to_zyield(hi, &pr));
        assert!(zyield_to_zephusd(lo, &pr) <= zyield_to_zephusd(hi, &pr));
        assert!(zeph_to_asset_fee(lo, REALISTIC_FEE_RATE) <= zeph_to_asset_fee(hi, REALISTIC_FEE_RATE));
        assert!(asset_to_zeph_fee(lo, REALISTIC_FEE_RATE) <= asset_to_zeph_fee(hi, REALISTIC_FEE_RATE));
    }

    #[test]
    fn mint_stable_allows_monotonically_around_min_ratio(
        zeph in 1u64..=1_000_000_000u64,
        stables in 1u64..=1_000_000_000u64,
        spot_lo in 0u64..=1_000_000_000u64,
        extra in 0u64..=1_000_000_000u64,
    ) {
        let supply = CirculatingSupply { zeph, stables, ..CirculatingSupply::default() };
        let history = full_history(4 * COIN);
        let spot_hi = spot_lo.saturating_add(extra);
        let ok_lo = reserve_ratio_satisfied(
            &supply, &history, &record_with_spot(spot_lo),
            TransactionType::MintStable, 0, 0, 0, 5,
        ).is_ok();
        let ok_hi = reserve_ratio_satisfied(
            &supply, &history, &record_with_spot(spot_hi),
            TransactionType::MintStable, 0, 0, 0, 5,
        ).is_ok();
        assert!(ok_lo <= ok_hi);
    }

    #[test]
    fn mint_reserve_rejects_monotonically_around_max_ratio(
        zeph in 1u64..=1_000_000_000u64,
        stables in (100 * COIN)..=(100 * COIN + 1_000_000_000u64),
        spot_lo in 0u64..=1_000_000_000u64,
        extra in 0u64..=1_000_000_000u64,
    ) {
        let supply = CirculatingSupply { zeph, stables, ..CirculatingSupply::default() };
        let history = full_history(0);
        let spot_hi = spot_lo.saturating_add(extra);
        let ok_lo = reserve_ratio_satisfied(
            &supply, &history, &record_with_spot(spot_lo),
            TransactionType::MintReserve, 0, 0, 0, 5,
        ).is_ok();
        let ok_hi = reserve_ratio_satisfied(
            &supply, &history, &record_with_spot(spot_hi),
            TransactionType::MintReserve, 0, 0, 0, 5,
        ).is_ok();
        assert!(ok_hi <= ok_lo);
    }

    #[test]
    fn conversion_fees_never_increase_output(amount in 0u64..=1_000_000_000_000_000_000u64) {
        let pr = realistic_pr();
        // ZRS minting pays a 1% fee from HF5 onward and nothing before it.
        assert!(zeph_to_zephrsv(amount, &pr, 5) <= zeph_to_zephrsv(amount, &pr, 4));
        // ZSD minting pays a 2% fee before HF5 and a 0.1% fee afterward.
        assert!(zeph_to_zephusd(amount, &pr, 4) <= zeph_to_zephusd(amount, &pr, 5));
    }
}

const REALISTIC_FEE_RATE: u64 = 11_314_541_760_000;

fn realistic_pr() -> PricingRecord {
    PricingRecord {
        spot: 87_762_250_000,
        moving_average: 88_429_740_000,
        stable: 11_394_420_720_000,
        stable_ma: 11_314_541_760_000,
        reserve: 601_554_890_000,
        reserve_ma: 602_268_440_000,
        reserve_ratio: 5_796_129_660_000,
        reserve_ratio_ma: 5_839_929_620_000,
        yield_price: 2_101_927_600_000,
        timestamp: 1_796_680_031,
        signature: [0_u8; 64],
    }
}

fn arb_pricing_record() -> impl proptest::strategy::Strategy<Value = PricingRecord> {
    use proptest::prelude::*;
    (
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(
            |(
                spot,
                moving_average,
                stable,
                stable_ma,
                reserve,
                reserve_ma,
                reserve_ratio,
                reserve_ratio_ma,
                yield_price,
                timestamp,
            )| PricingRecord {
                spot,
                moving_average,
                stable,
                stable_ma,
                reserve,
                reserve_ma,
                reserve_ratio,
                reserve_ratio_ma,
                yield_price,
                timestamp,
                signature: [0_u8; 64],
            },
        )
}
