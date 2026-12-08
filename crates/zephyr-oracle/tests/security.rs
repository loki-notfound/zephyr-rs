//! Security regressions for pricing record parsing.
//!
//! `ZEPH-SB-001` (zephyr-security-benchmark): `oracle::pricing_record::_load`
//! decoded an unbounded `signature` hex string into a fixed 64 byte array.
//! The Rust record stores the signature in a `[u8; 64]` so the overflow is
//! impossible, and these tests pin the patched C++ acceptance rule: empty or
//! missing means the zero signature, otherwise exactly 128 strict hex digits.

use serde_json::{json, Value};
use zephyr_oracle::PricingRecord;

fn record_json(signature: Option<&str>) -> Value {
    let mut value = json!({
        "spot": 1_u64,
        "moving_average": 2_u64,
        "stable": 3_u64,
        "stable_ma": 4_u64,
        "reserve": 5_u64,
        "reserve_ma": 6_u64,
        "reserve_ratio": 7_u64,
        "reserve_ratio_ma": 8_u64,
        "yield_price": 9_u64,
        "timestamp": 10_u64,
    });
    if let Some(signature) = signature {
        value["signature"] = json!(signature);
    }
    value
}

fn parse(signature: Option<&str>) -> Result<PricingRecord, serde_json::Error> {
    serde_json::from_value(record_json(signature))
}

#[test]
fn zeph_sb_001_oversized_signature_is_rejected() {
    // `tests/repro_oversized_sig.bin` carries more than 128 hex digits.
    let oversized = "ab".repeat(65);
    assert!(parse(Some(&oversized)).is_err());
    let huge = "ff".repeat(4096);
    assert!(parse(Some(&huge)).is_err());
}

#[test]
fn zeph_sb_001_short_and_non_hex_signatures_are_rejected() {
    assert!(parse(Some(&"ab".repeat(63))).is_err());
    assert!(parse(Some(&"a".repeat(127))).is_err());
    // `from_str_radix` would accept "+f"; `hex_to_pod` does not.
    let plus = format!("+f{}", "00".repeat(63));
    assert_eq!(plus.len(), 128);
    assert!(parse(Some(&plus)).is_err());
    let letter = format!("zz{}", "00".repeat(63));
    assert!(parse(Some(&letter)).is_err());
}

#[test]
fn zeph_sb_001_empty_or_missing_signature_is_the_zero_signature() {
    assert_eq!(parse(Some("")).unwrap().signature, [0_u8; 64]);
    assert_eq!(parse(None).unwrap().signature, [0_u8; 64]);
}

#[test]
fn zeph_sb_001_valid_signature_round_trips_byte_for_byte() {
    let hex: String = (0..64_u8).map(|byte| format!("{byte:02X}")).collect();
    let record = parse(Some(&hex)).unwrap();
    let expected: Vec<u8> = (0..64_u8).collect();
    assert_eq!(record.signature.as_slice(), expected.as_slice());
    // `pricing_record::store` always writes 128 lower case digits.
    let written = serde_json::to_value(&record).unwrap();
    assert_eq!(written["signature"], json!(hex.to_ascii_lowercase()));
}
