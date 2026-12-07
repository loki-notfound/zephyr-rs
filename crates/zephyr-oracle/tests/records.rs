use zephyr_oracle::{PricingRecord, PricingRecordVersion};
use zephyr_primitives::Network;

fn sample() -> PricingRecord {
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
        signature: [0x5a; 64],
    }
}

#[test]
fn version_selection_matches_reference() {
    assert_eq!(
        PricingRecordVersion::for_hard_fork(2),
        PricingRecordVersion::V1
    );
    assert_eq!(
        PricingRecordVersion::for_hard_fork(3),
        PricingRecordVersion::V2
    );
    assert_eq!(
        PricingRecordVersion::for_hard_fork(4),
        PricingRecordVersion::V3
    );
    assert_eq!(
        PricingRecordVersion::for_hard_fork(5),
        PricingRecordVersion::V3
    );
    assert_eq!(
        PricingRecordVersion::for_hard_fork(6),
        PricingRecordVersion::V4
    );
    assert_eq!(PricingRecordVersion::V4.size(), 144);
}

#[test]
fn wire_roundtrip_keeps_all_fields() {
    let record = sample();
    for hf in [3, 4, 6, 11] {
        let bytes = record.to_bytes(hf);
        let decoded = PricingRecord::from_bytes_exact(&bytes, hf).unwrap();
        match hf {
            3 => {
                assert_eq!(decoded.spot, record.spot);
                assert_eq!(decoded.reserve_ratio, 0);
                assert_eq!(decoded.yield_price, 0);
            }
            4 => {
                assert_eq!(decoded.reserve_ratio, record.reserve_ratio);
                assert_eq!(decoded.yield_price, 0);
            }
            _ => assert_eq!(decoded, record),
        }
    }
}

#[test]
fn canonical_message_switches_at_pr_update() {
    let record = sample();
    assert_eq!(
        record.canonical_message(4),
        r#"{"spot":87762250000,"moving_average":88429740000,"timestamp":1796680031}"#
    );
    assert_eq!(
        record.canonical_message(5),
        r#"{"spot":87762250000,"timestamp":1796680031}"#
    );
    assert_eq!(
        record.canonical_message(11),
        r#"{"spot":87762250000,"timestamp":1796680031}"#
    );
}

#[test]
fn mainnet_oracle_key_parses() {
    // A zero signature must fail verification rather than fail key parsing.
    let mut record = sample();
    record.signature = [0; 64];
    assert!(matches!(
        record.verify_signature(Network::Mainnet.config().oracle_public_key, 11),
        Err(zephyr_oracle::OracleError::InvalidSignature)
    ));
}

#[test]
fn reference_testnet_signature_verifies() {
    // Golden vector from ../reference/zephyr/tests/unit_tests/oracle.cpp.
    let signature = zephyr_crypto::from_hex(
        "a4eebd24d684240635f8f0dae4347a87f951ff8220495f6982e4e52359bc1fb8\
             028b11e02e4ddea503b3c175984836e90e4f65599ab2b1fa632ccb4a915a95f9",
    )
    .unwrap();
    let mut record = PricingRecord {
        spot: 2_915_484_310_000,
        moving_average: 2_924_650_120_000,
        timestamp: 1_691_040_826,
        signature: signature.try_into().unwrap(),
        ..PricingRecord::default()
    };
    record
        .verify_signature(Network::Testnet.config().oracle_public_key, 3)
        .expect("reference signature must verify");

    record.spot = 1;
    assert!(record
        .verify_signature(Network::Testnet.config().oracle_public_key, 3)
        .is_err());

    record.spot = 2_915_484_310_000;
    record.signature[0] ^= 0xff;
    assert!(record
        .verify_signature(Network::Testnet.config().oracle_public_key, 3)
        .is_err());
}

#[test]
fn missing_rate_rules_follow_hard_fork() {
    let mut record = sample();
    assert!(!record.has_missing_rates(3));
    record.reserve_ratio = 0;
    assert!(!record.has_missing_rates(3));
    assert!(record.has_missing_rates(4));
    record.reserve_ratio = 1;
    record.reserve_ratio_ma = 0;
    assert!(!record.has_missing_rates(4));
    assert!(record.has_missing_rates(5));
    record.reserve_ratio_ma = 1;
    record.yield_price = 0;
    assert!(!record.has_missing_rates(5));
    assert!(record.has_missing_rates(6));
}
