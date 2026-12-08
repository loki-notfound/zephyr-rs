//! Differential checks of the Rust constant tables against the C++ reference.
//!
//! The reference tree is read-only. Set `ZEPHYR_REFERENCE_DIR` to override the
//! default sibling checkout at `../../../reference/zephyr`.

use std::fs;
use std::path::{Path, PathBuf};

use zephyr_primitives::hardforks::{schedule, HardFork};
use zephyr_primitives::network::{Network, NetworkConfig};

fn reference_root() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("ZEPHYR_REFERENCE_DIR") {
        let path = PathBuf::from(path);
        return path.exists().then_some(path);
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../reference/zephyr");
    path.exists().then_some(path)
}

fn read_reference(relative: &str) -> Option<String> {
    let root = reference_root()?;
    fs::read_to_string(root.join(relative)).ok()
}

fn parse_hex_u64(text: &str, marker: &str) -> Option<u64> {
    let start = text.find(marker)?;
    let tail = &text[start + marker.len()..];
    let token = tail
        .split(|character: char| character == ';' || character.is_whitespace())
        .find(|token| !token.is_empty())?;
    let token = token.trim_end_matches(';');
    if let Some(hex) = token.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        token.parse().ok()
    }
}

fn parse_u64(text: &str, marker: &str) -> Option<u64> {
    let start = text.find(marker)?;
    let tail = &text[start + marker.len()..];
    let token = tail
        .split(|character: char| character == ';' || character.is_whitespace())
        .find(|token| !token.is_empty())?;
    token.trim_end_matches(';').parse().ok()
}

fn parse_string(text: &str, marker: &str) -> Option<String> {
    let start = text.find(marker)?;
    let tail = &text[start + marker.len()..];
    let quote = tail.find('"')?;
    let rest = &tail[quote + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn parse_network_id(text: &str) -> Option<[u8; 16]> {
    let start = text.find("NETWORK_ID =")?;
    let tail = &text[start..];
    let open = tail.find('{')?;
    let body = &tail[open + 1..];
    let end = body.find("};")?;
    let bytes: Vec<u8> = body[..end]
        .split(',')
        .filter_map(|item| {
            let index = item.find("0x")?;
            let hex = item.get(index + 2..index + 4)?;
            u8::from_str_radix(hex, 16).ok()
        })
        .collect();
    bytes.try_into().ok()
}

fn assert_config_matches(section: &str, config: &NetworkConfig) {
    assert_eq!(
        parse_hex_u64(section, "CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX =").unwrap(),
        config.address_prefix
    );
    assert_eq!(
        parse_hex_u64(
            section,
            "CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX ="
        )
        .unwrap(),
        config.integrated_address_prefix
    );
    assert_eq!(
        parse_hex_u64(section, "CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX =").unwrap(),
        config.subaddress_prefix
    );
    assert_eq!(
        parse_u64(section, "P2P_DEFAULT_PORT =").unwrap(),
        u64::from(config.p2p_port)
    );
    assert_eq!(
        parse_u64(section, "RPC_DEFAULT_PORT =").unwrap(),
        u64::from(config.rpc_port)
    );
    assert_eq!(
        parse_u64(section, "ZMQ_RPC_DEFAULT_PORT =").unwrap(),
        u64::from(config.zmq_rpc_port)
    );
    assert_eq!(parse_network_id(section).unwrap(), config.network_id);
    assert_eq!(
        parse_string(section, "GENESIS_TX =").unwrap(),
        config.genesis_tx
    );
    assert_eq!(
        parse_u64(section, "GENESIS_NONCE =").unwrap(),
        u64::from(config.genesis_nonce)
    );
    assert_eq!(
        parse_string(section, "GOVERNANCE_WALLET_ADDRESS =").unwrap(),
        config.governance_wallet
    );
    assert_eq!(
        parse_string(section, "GOV_WALLET_ADDRESS_2 =").unwrap(),
        config.governance_wallet_2
    );

    for url in config.oracle_urls {
        assert!(
            section.contains(url),
            "oracle URL {url} missing from reference section"
        );
    }
    for line in config
        .oracle_public_key
        .lines()
        .filter(|line| !line.is_empty())
    {
        let escaped = line.replace('\n', "");
        assert!(
            section.contains(&escaped),
            "oracle key line {escaped} missing from reference section"
        );
    }
}

fn parse_hard_forks(text: &str, array_name: &str) -> Vec<HardFork> {
    let start = text.find(array_name).unwrap();
    let tail = &text[start..];
    let end = tail.find("};").unwrap();
    let body = &tail[..end];
    let mut forks = Vec::new();
    for line in body.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if !line.starts_with('{') || !line.contains('}') {
            continue;
        }
        let inner = line
            .trim_start_matches('{')
            .split('}')
            .next()
            .unwrap_or("")
            .trim();
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 4 {
            continue;
        }
        forks.push(HardFork {
            version: parts[0].parse().unwrap(),
            height: parts[1].parse().unwrap(),
            threshold: parts[2].parse().unwrap(),
            time: parts[3].parse().unwrap(),
        });
    }
    forks
}

#[test]
fn network_config_matches_cryptonote_config_h() {
    let Some(text) = read_reference("src/cryptonote_config.h") else {
        eprintln!("reference checkout missing, skipping C++ config parity test");
        return;
    };

    let testnet_start = text.find("namespace testnet").unwrap();
    let stagenet_start = text.find("namespace stagenet").unwrap();
    let mainnet = &text[..testnet_start];
    let testnet = &text[testnet_start..stagenet_start];
    let stagenet = &text[stagenet_start..];

    assert_config_matches(mainnet, Network::Mainnet.config());
    assert_config_matches(testnet, Network::Testnet.config());
    assert_config_matches(stagenet, Network::Stagenet.config());
    assert_eq!(Network::Fakechain.config(), Network::Mainnet.config());
}

#[test]
fn hard_fork_schedule_matches_hardforks_cpp() {
    let Some(text) = read_reference("src/hardforks/hardforks.cpp") else {
        eprintln!("reference checkout missing, skipping C++ hard-fork parity test");
        return;
    };

    for (network, array_name) in [
        (Network::Mainnet, "mainnet_hard_forks"),
        (Network::Testnet, "testnet_hard_forks"),
        (Network::Stagenet, "stagenet_hard_forks"),
    ] {
        let reference = parse_hard_forks(&text, array_name);
        assert_eq!(
            reference,
            schedule(network).forks.to_vec(),
            "{array_name} drifted from the C++ table"
        );
    }

    let version_1_till = parse_u64(&text, "mainnet_hard_fork_version_1_till =").unwrap();
    assert_eq!(version_1_till, schedule(Network::Mainnet).version_1_till);
}

#[test]
fn canonical_consensus_constants_are_pinned() {
    // These literals are duplicated on purpose: a silent edit to the table must
    // fail this test even when the reference checkout is unavailable.
    let mainnet = Network::Mainnet.config();
    assert_eq!(mainnet.address_prefix, 0x6241_d18c0);
    assert_eq!(mainnet.integrated_address_prefix, 0xc4f7_d18c0);
    assert_eq!(mainnet.subaddress_prefix, 0x08dd_58c0);
    assert_eq!(mainnet.p2p_port, 17766);
    assert_eq!(mainnet.rpc_port, 17767);
    assert_eq!(mainnet.genesis_nonce, 10000);
    assert_eq!(mainnet.network_id[15], 0x10);
    assert_eq!(Network::Testnet.config().network_id[15], 0x11);
    assert_eq!(Network::Stagenet.config().network_id[15], 0x12);

    assert_eq!(
        zephyr_primitives::fork_version_for_height(Network::Mainnet, 0),
        1
    );
    assert_eq!(
        zephyr_primitives::fork_version_for_height(Network::Mainnet, 1_999),
        1
    );
    assert_eq!(
        zephyr_primitives::fork_version_for_height(Network::Mainnet, 2_000),
        2
    );
    assert_eq!(
        zephyr_primitives::fork_version_for_height(Network::Mainnet, 536_000),
        11
    );
    assert_eq!(
        zephyr_primitives::fork_height_for_version(Network::Mainnet, 11),
        Some(536_000)
    );
}

#[test]
fn genesis_hex_decodes() {
    for network in [Network::Mainnet, Network::Testnet, Network::Stagenet] {
        let hex = network.config().genesis_tx;
        assert_eq!(hex.len() % 2, 0);
        assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let bytes = hex_to_bytes(hex);
        let mut reader = zephyr_primitives::Reader::new(&bytes);
        assert!(reader.read_varint().is_ok());
    }
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

/// `ZR-05`: `CURRENT_TRANSACTION_VERSION` is read from `cryptonote_config.h`.
#[test]
fn current_transaction_version_matches_cryptonote_config_h() {
    assert_eq!(zephyr_primitives::CURRENT_TRANSACTION_VERSION, 3);
    let Some(text) = read_reference("src/cryptonote_config.h") else {
        eprintln!("reference checkout missing, skipping transaction version parity test");
        return;
    };
    let line = text
        .lines()
        .find(|line| line.contains("#define CURRENT_TRANSACTION_VERSION"))
        .expect("CURRENT_TRANSACTION_VERSION define");
    let value: u64 = line
        .split_whitespace()
        .nth(2)
        .and_then(|value| value.parse().ok())
        .expect("numeric CURRENT_TRANSACTION_VERSION");
    assert_eq!(value, zephyr_primitives::CURRENT_TRANSACTION_VERSION);
}
