//! Differential signature tests against the captured devnet pricing records.
//!
//! The devnet at `https://zph-dev.parnote.org` reports `nettype=mainnet` but
//! signs pricing records with a private oracle key that is not present in
//! `cryptonote_config.h`. The public modulus below is recovered exactly from
//! the golden signatures themselves: for every valid RSA signature `s` over
//! message `m`, the modulus divides `s^65537 - emsa(m)`, so the greatest common
//! divisor of that quantity across two independent signatures recovers `n`.
//! The recovered key reproduces OpenSSL `EVP_DigestVerify` for every captured
//! pricing record.

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Deserialize;
use zephyr_oracle::{OracleError, PricingRecord};
use zephyr_primitives::Network;

/// Devnet oracle public key, recovered from the golden signatures.
const DEVNET_ORACLE_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMeemxHwMpvZktW4KHkFrWwjqCsVlQYF\n\
T2zWK4n7mICZY3MhS+mFPVXWq1NdpTVZBpcisaBL557eBWBzNMkDT5kCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

/// The devnet chain is captured at hard fork version 11.
const DEVNET_HF_VERSION: u8 = 11;

#[derive(Deserialize)]
struct BlocksFile {
    blocks: Vec<BlockEntry>,
}

#[derive(Deserialize)]
struct BlockEntry {
    pricing_record: PricingRecord,
}

#[derive(Deserialize)]
struct MaWindowFile {
    headers: Vec<HeaderEntry>,
    reserve_info: ReserveInfoEntry,
}

#[derive(Deserialize)]
struct HeaderEntry {
    pricing_record: PricingRecord,
}

#[derive(Deserialize)]
struct ReserveInfoEntry {
    pr: PricingRecord,
}

fn vectors_dir() -> PathBuf {
    if let Ok(directory) = std::env::var("ZEPHYR_VECTORS_DIR") {
        return PathBuf::from(directory);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

fn load<T: DeserializeOwned>(name: &str) -> T {
    let path = vectors_dir().join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|error| {
        panic!("failed to read {}: {error}", path.display());
    });
    serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        panic!("failed to parse {}: {error}", path.display());
    })
}

fn collect_records() -> Vec<PricingRecord> {
    let blocks: BlocksFile = load("devnet_blocks.json");
    let window: MaWindowFile = load("devnet_ma_window.json");
    let mut records: Vec<PricingRecord> = blocks
        .blocks
        .into_iter()
        .map(|entry| entry.pricing_record)
        .collect();
    records.extend(window.headers.into_iter().map(|entry| entry.pricing_record));
    records.push(window.reserve_info.pr);
    records
}

#[test]
fn every_devnet_pricing_record_verifies() {
    let records = collect_records();
    assert!(!records.is_empty(), "expected captured pricing records");
    let mut verified = 0;
    for record in &records {
        record
            .verify_signature(DEVNET_ORACLE_PUBLIC_KEY, DEVNET_HF_VERSION)
            .unwrap_or_else(|error| {
                panic!(
                    "devnet pricing record with spot {} timestamp {} failed: {error}",
                    record.spot, record.timestamp
                )
            });
        verified += 1;
    }
    assert!(verified >= 900, "expected a full devnet signature replay");
}

#[test]
fn mutated_spot_is_rejected() {
    let mut record = collect_records()
        .into_iter()
        .find(|record| !record.is_empty())
        .expect("a non-empty devnet record");
    record.spot += 1;
    assert_eq!(
        record.verify_signature(DEVNET_ORACLE_PUBLIC_KEY, DEVNET_HF_VERSION),
        Err(OracleError::InvalidSignature)
    );
}

#[test]
fn mutated_timestamp_is_rejected() {
    let mut record = collect_records()
        .into_iter()
        .find(|record| !record.is_empty())
        .expect("a non-empty devnet record");
    record.timestamp += 1;
    assert_eq!(
        record.verify_signature(DEVNET_ORACLE_PUBLIC_KEY, DEVNET_HF_VERSION),
        Err(OracleError::InvalidSignature)
    );
}

#[test]
fn mutated_signature_bit_is_rejected() {
    let mut record = collect_records()
        .into_iter()
        .find(|record| !record.is_empty())
        .expect("a non-empty devnet record");
    record.signature[0] ^= 0x01;
    assert_eq!(
        record.verify_signature(DEVNET_ORACLE_PUBLIC_KEY, DEVNET_HF_VERSION),
        Err(OracleError::InvalidSignature)
    );
}

#[test]
fn wrong_network_key_is_rejected() {
    let record = collect_records()
        .into_iter()
        .find(|record| !record.is_empty())
        .expect("a non-empty devnet record");
    for key in [
        Network::Mainnet.config().oracle_public_key,
        Network::Testnet.config().oracle_public_key,
        Network::Stagenet.config().oracle_public_key,
    ] {
        assert_eq!(
            record.verify_signature(key, DEVNET_HF_VERSION),
            Err(OracleError::InvalidSignature)
        );
    }
}

#[test]
fn malformed_public_key_is_rejected() {
    let record = collect_records()
        .into_iter()
        .find(|record| !record.is_empty())
        .expect("a non-empty devnet record");
    for malformed in [
        "not a pem key",
        "",
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMeemxHwMpvZktW4KHkFrWwjqCsVlQYF\n-----END PUBLIC KEY-----\n",
    ] {
        assert!(matches!(
            record.verify_signature(malformed, DEVNET_HF_VERSION),
            Err(OracleError::InvalidPublicKey(_))
        ));
    }
}

#[test]
fn malformed_pkcs1_padding_is_rejected() {
    let mut record = collect_records()
        .into_iter()
        .find(|record| !record.is_empty())
        .expect("a non-empty devnet record");

    // A zero signature decodes to a zero encoding whose leading 0x00 0x00
    // prefix is the classic Bleichenbacher shape. The strict RFC 8017 check
    // must reject it, not accept the slack.
    record.signature = [0_u8; 64];
    assert_eq!(
        record.verify_signature(DEVNET_ORACLE_PUBLIC_KEY, DEVNET_HF_VERSION),
        Err(OracleError::InvalidSignature)
    );

    record.signature = [0xff_u8; 64];
    assert_eq!(
        record.verify_signature(DEVNET_ORACLE_PUBLIC_KEY, DEVNET_HF_VERSION),
        Err(OracleError::InvalidSignature)
    );
}
