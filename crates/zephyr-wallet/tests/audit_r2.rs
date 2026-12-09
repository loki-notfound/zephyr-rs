//! Round 2 deep verify remediation regressions for `zephyr-wallet`.
//!
//! * `Z4`: pricing records supplied by a daemon are checked against the
//!   pinned oracle key before any conversion is built.

use zephyr_oracle::PricingRecord;
use zephyr_primitives::{decode_hex, Network};
use zephyr_wallet::{
    verify_pricing_history, verify_pricing_record, ConversionContext, WalletError,
};

/// Key that signed the captured devnet records in `vectors/devnet_blocks.json`
/// (heights 632314 and 632324, hard fork 11).
const DEVNET_ORACLE_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMeemxHwMpvZktW4KHkFrWwjqCsVlQYF\n\
T2zWK4n7mICZY3MhS+mFPVXWq1NdpTVZBpcisaBL557eBWBzNMkDT5kCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

const RECORD_632314: &str = "e01946401100000010990b891200000020d08d6b460c0000008e8e3c730b0000a0b0fc1c860000000066706488000000e0352c2472040000c0b984c7c6040000b0c029f6e5010000c4a0146b0000000096dc6e000e570c1a1a147091c784744aa88981aa7fe7781c88c48fc8dbb03a9e2a7037b52c6b4b6200539ab8dd42728767639163d7ddd648ec531540cd89f029";
const RECORD_632324: &str = "005d2e2c1100000070589f8a12000000502755c8540c000030091f16720b0000a075e7f485000000809df16788000000a08598e46c040000a0efec2fc7040000a014cbf7e5010000f0a1146b000000002b5d832a7b65593ebf9257c3b0c3005c841b01e4a6607a2578dd9cea35e8c10e7f1fe3da59f9efaff9f20364ef9d4300150b44ad559a5b21d624bbe7b83e2565";
const HF: u8 = 11;

fn record(hex: &str) -> PricingRecord {
    PricingRecord::from_bytes_exact(&decode_hex(hex).unwrap(), HF).unwrap()
}

/// `Z4`: a genuine record verifies; a tampered rate, a forged signature, or
/// the wrong network key is rejected; an empty record (oracle outage) is
/// let through for the builder to refuse; any record before the Djed fork
/// is forged.
#[test]
fn z4_tampered_pricing_records_are_rejected() {
    let genuine = record(RECORD_632314);
    verify_pricing_record(&genuine, HF, DEVNET_ORACLE_PUBLIC_KEY).unwrap();

    let mut inflated = genuine.clone();
    inflated.spot = inflated.spot.saturating_mul(10);
    assert!(matches!(
        verify_pricing_record(&inflated, HF, DEVNET_ORACLE_PUBLIC_KEY),
        Err(WalletError::UntrustedPricingRecord(_))
    ));
    let mut forged = genuine.clone();
    forged.signature[5] ^= 0x01;
    assert!(verify_pricing_record(&forged, HF, DEVNET_ORACLE_PUBLIC_KEY).is_err());
    assert!(
        verify_pricing_record(&genuine, HF, Network::Mainnet.config().oracle_public_key).is_err()
    );

    verify_pricing_record(&PricingRecord::default(), HF, DEVNET_ORACLE_PUBLIC_KEY).unwrap();
    assert!(verify_pricing_record(&genuine, 3, DEVNET_ORACLE_PUBLIC_KEY).is_err());
}

/// `Z4`: one tampered history entry rejects the whole conversion context.
#[test]
fn z4_tampered_history_rejects_the_conversion_context() {
    let history = vec![
        record(RECORD_632314),
        PricingRecord::default(),
        record(RECORD_632324),
    ];
    verify_pricing_history(&history, HF, DEVNET_ORACLE_PUBLIC_KEY).unwrap();
    let mut context = ConversionContext {
        pricing_record: record(RECORD_632324),
        pricing_record_height: 632_324,
        supply: None,
        history,
    };
    context.verify_oracle(HF, DEVNET_ORACLE_PUBLIC_KEY).unwrap();
    // From HF5 on the oracle signs `spot` and `timestamp` only.
    context.history[2].spot += 1;
    assert!(matches!(
        context.verify_oracle(HF, DEVNET_ORACLE_PUBLIC_KEY),
        Err(WalletError::UntrustedPricingRecord(reason)) if reason.contains("entry 2")
    ));
}
