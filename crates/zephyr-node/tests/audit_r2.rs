//! Round 2 deep verify remediation regressions for `zephyrd-rs`.
//!
//! * `Z2`: a build without RandomX refuses to run mainnet unless the
//!   operator passes `--allow-untrusted-no-pow`.
//! * `Z6`: the hardcoded mainnet checkpoint and the operator
//!   `checkpoints.json` are enforced by the block validator.

use std::collections::HashMap;

use zephyr_node::{
    BlockValidator, Checkpoints, NodeStore, ValidationContext, ValidationError, ValidatorConfig,
};
use zephyr_primitives::{Block, Network};

/// `Z6` (a): the validator rejects a block at a checkpoint height whose id
/// differs from the pinned id, before any other rule runs.
#[test]
fn z6_validator_rejects_a_wrong_hash_at_a_checkpoint_height() {
    let store = NodeStore::in_memory().unwrap();
    let genesis_id = store.seed_genesis(Network::Mainnet).unwrap();
    let record = store.block_record(0).unwrap().unwrap();
    let genesis = Block::from_bytes(&record.block_blob.unwrap()).unwrap();
    assert_eq!(genesis.id(), genesis_id);

    let empty = HashMap::new();
    let context = ValidationContext {
        height: 0,
        parent: None,
        recent_timestamps: &[],
        pricing_history: &[],
        referenced_pricing: &empty,
        supply: None,
        transactions: &HashMap::new(),
        base_reward: None,
        block_weight: 0,
        now: None,
        ledger: None,
    };
    let mut forged = genesis.clone();
    forged.header.nonce ^= 1;
    let validator = BlockValidator::new(ValidatorConfig::for_network(Network::Mainnet));
    assert!(matches!(
        validator.validate_block(&forged, &context),
        Err(ValidationError::CheckpointMismatch(_))
    ));

    let mut pinned = Checkpoints::none();
    pinned.add(0, &zephyr_node::to_hex(&[0x42; 32])).unwrap();
    let config = ValidatorConfig {
        checkpoints: pinned,
        ..ValidatorConfig::replay(Network::Mainnet, "")
    };
    let error = BlockValidator::new(config)
        .validate_block(&genesis, &context)
        .unwrap_err();
    assert!(
        matches!(&error, ValidationError::CheckpointMismatch(reason) if reason.contains("height 0")),
        "{error}"
    );
}

/// `Z6`: on mainnet `checkpoints.json` in the data directory adds operator
/// checkpoints above the hardcoded table; other networks ignore it.
#[test]
fn z6_mainnet_loads_operator_checkpoints_json() {
    let dir = std::env::temp_dir().join(format!("zephyr-r2-checkpoints-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("checkpoints.json"),
        format!(
            r#"{{"hashlines":[{{"height":1000,"hash":"{}"}}]}}"#,
            "ab".repeat(32)
        ),
    )
    .unwrap();
    let mainnet = Checkpoints::load(Network::Mainnet, &dir).unwrap();
    assert_eq!(mainnet.max_height(), Some(1000));
    assert!(mainnet.get(0).is_some());
    let testnet = Checkpoints::load(Network::Testnet, &dir).unwrap();
    assert!(testnet.is_empty());
    std::fs::write(dir.join("checkpoints.json"), "{").unwrap();
    assert!(Checkpoints::load(Network::Mainnet, &dir).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `Z2` (c): the `--no-default-features` binary refuses mainnet without
/// `--allow-untrusted-no-pow` and creates no data directory.
#[cfg(not(feature = "randomx"))]
#[test]
fn z2_no_default_features_binary_refuses_mainnet() {
    let dir = std::env::temp_dir().join(format!("zephyr-r2-nopow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zephyrd-rs"))
        .args(["--network", "mainnet", "--data-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--allow-untrusted-no-pow"), "{stderr}");
    assert!(!dir.exists());

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zephyrd-rs"))
        .args(["import-raw", "--input", "/nonexistent.raw"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--allow-untrusted-no-pow"), "{stderr}");
}
