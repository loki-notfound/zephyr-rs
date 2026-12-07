//! Network identifiers and the per-network consensus configuration table.
//!
//! Every value in this module is copied verbatim from
//! `../reference/zephyr/src/cryptonote_config.h`. The Rust integration tests
//! parse that header again and assert that this table has not drifted.

use core::fmt;

/// A Zephyr network type. Mirrors `cryptonote::network_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// Production network.
    Mainnet,
    /// Public test network.
    Testnet,
    /// Public staging network.
    Stagenet,
    /// Private regression network. It reuses the mainnet address and network
    /// identifiers and receives its hard-fork schedule at runtime.
    Fakechain,
}

impl Network {
    /// Lower-case network name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Stagenet => "stagenet",
            Self::Fakechain => "fakechain",
        }
    }

    /// Parse a network name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "mainnet" | "MAINNET" => Some(Self::Mainnet),
            "testnet" | "TESTNET" => Some(Self::Testnet),
            "stagenet" | "STAGENET" => Some(Self::Stagenet),
            "fakechain" | "FAKECHAIN" => Some(Self::Fakechain),
            _ => None,
        }
    }

    /// Return the C++ `network_type` numeric discriminant.
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::Mainnet => 0,
            Self::Testnet => 1,
            Self::Stagenet => 2,
            Self::Fakechain => 3,
        }
    }

    /// Return the static configuration for this network. Fakechain deliberately
    /// returns the mainnet configuration, matching `get_config(FAKECHAIN)`.
    #[must_use]
    pub const fn config(self) -> &'static NetworkConfig {
        match self {
            Self::Mainnet | Self::Fakechain => &MAINNET_CONFIG,
            Self::Testnet => &TESTNET_CONFIG,
            Self::Stagenet => &STAGENET_CONFIG,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-network constants from `cryptonote::config_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Address varint prefix for standard addresses.
    pub address_prefix: u64,
    /// Address varint prefix for integrated addresses.
    pub integrated_address_prefix: u64,
    /// Address varint prefix for subaddresses.
    pub subaddress_prefix: u64,
    /// Default P2P port.
    pub p2p_port: u16,
    /// Default JSON-RPC port.
    pub rpc_port: u16,
    /// Default ZMQ RPC port.
    pub zmq_rpc_port: u16,
    /// P2P network identifier UUID bytes.
    pub network_id: [u8; 16],
    /// Genesis transaction blob as lower-case hex.
    pub genesis_tx: &'static str,
    /// Genesis nonce.
    pub genesis_nonce: u32,
    /// Oracle endpoints queried for pricing records.
    pub oracle_urls: [&'static str; 3],
    /// PEM encoded oracle RSA public key.
    pub oracle_public_key: &'static str,
    /// Governance wallet address.
    pub governance_wallet: &'static str,
    /// Secondary governance wallet address.
    pub governance_wallet_2: &'static str,
}

/// Mainnet configuration.
pub const MAINNET_CONFIG: NetworkConfig = NetworkConfig {
    address_prefix: 0x6241d18c0,
    integrated_address_prefix: 0xc4f7d18c0,
    subaddress_prefix: 0x8dd58c0,
    p2p_port: 17766,
    rpc_port: 17767,
    zmq_rpc_port: 17768,
    network_id: [
        0x12, 0x20, 0xF1, 0x73, 0x63, 0x02, 0x44, 0x61, 0x17, 0x31, 0x00, 0x82, 0x16, 0xB1,
        0xB2, 0x10,
    ],
    genesis_tx: "023c01ff00018080c89d9deb96f80602e67dae0090a351d556353dab49e751b1d40fca6e5ee2ee76550f8318c6d849ab045a45504802210175eeac3f23353a4e1edc167399bcff6061fe7e75f29fe230fd3a33def075e88000000000",
    genesis_nonce: 10000,
    oracle_urls: [
        "oracle.zephyrprotocol.com:443",
        "oracle-02.zephyrprotocol.com:443",
        "oracle-03.zephyrprotocol.com:443",
    ],
    oracle_public_key: "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAO5hVuc6ylYMbj3WhqOMoAcJ0SD4e3zW\nedsUmhQeYwBkelAaFyxhX4ZotP+b/cFr2mX5iuND1znEnMZkyg+YmtkCAwEAAQ==\n-----END PUBLIC KEY-----\n",
    governance_wallet: "ZEPHYR2jZrZXenfKejCcCmEkRzUYwXjgWfJF4yzdCznKQ8yQ3g3PsWUbZjzfzHbeTPMgXVmEuDKQUB9rPkgtVwyWRh9knU4EpfJ57",
    governance_wallet_2: "ZEPHYR38TQwQNCL1dXR9i6jM2KC6WUT9whix5w2eshEHRwEJZGPV6safh6yrJsEHs7WzXHLyEe4TAizDaupbaSD9a8XgeSyrDXT1J",
};

/// Testnet configuration.
pub const TESTNET_CONFIG: NetworkConfig = NetworkConfig {
    address_prefix: 0x334e41,
    integrated_address_prefix: 0xa8f330e41,
    subaddress_prefix: 0xf1fce41,
    p2p_port: 27766,
    rpc_port: 27767,
    zmq_rpc_port: 27768,
    network_id: [
        0x12, 0x20, 0xF1, 0x73, 0x63, 0x02, 0x44, 0x61, 0x17, 0x31, 0x00, 0x82, 0x16, 0xB1,
        0xB2, 0x11,
    ],
    genesis_tx: "023c01ff00018080c89d9deb96f80602004bb5fb36025afd27661ec402eb31044d9e2a1b49b1b04406070293c7a2cd9a045a455048052101baa0a1b0d8d4e8372e44889e24c6652c8c272d9f60c142363a5e4f147f2f333c00000000",
    genesis_nonce: 10001,
    oracle_urls: [
        "testnet-oracle.zephyrprotocol.com:443",
        "testnet-oracle-02.zephyrprotocol.com:443",
        "testnet-oracle-03.zephyrprotocol.com:443",
    ],
    oracle_public_key: "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMdjZLVtXH/nK3L+fXyaquZFrkHpKimc\n681dPqESb8CCZrckTyd3O0xGegU8dVIFUWM8mzylv09zlgrzigkfedECAwEAAQ==\n-----END PUBLIC KEY-----\n",
    governance_wallet: "ZPHTjbspy3MQWHUVsnRVWUhcWEKnaEiK3FBpsuwPzcCN1zDAuWGjFskcHC9jo6e8fF4UDzFbe5LGnU4ychM48E8D8ukYphLM6qu",
    governance_wallet_2: "ZPHTjbspy3MQWHUVsnRVWUhcWEKnaEiK3FBpsuwPzcCN1zDAuWGjFskcHC9jo6e8fF4UDzFbe5LGnU4ychM48E8D8ukYphLM6qu",
};

/// Stagenet configuration.
pub const STAGENET_CONFIG: NetworkConfig = NetworkConfig {
    address_prefix: 0x32ce41,
    integrated_address_prefix: 0x6cef28e41,
    subaddress_prefix: 0xedf4e41,
    p2p_port: 37766,
    rpc_port: 37767,
    zmq_rpc_port: 37768,
    network_id: [
        0x12, 0x20, 0xF1, 0x73, 0x63, 0x02, 0x44, 0x61, 0x17, 0x31, 0x00, 0x82, 0x16, 0xB1,
        0xB2, 0x12,
    ],
    genesis_tx: "023c01ff00018080c89d9deb96f80602cb168051e11f7c09388a2cbbf536c4e3bf9b59cf7dd9ba33986ad45b6870cbeb045a45504833210176e9c35428a7b35b25c6d34b8ab963843d19d932c80b197589d6b33323fece4300000000",
    genesis_nonce: 10002,
    oracle_urls: [
        "testnet-oracle.zephyrprotocol.com:443",
        "testnet-oracle-02.zephyrprotocol.com:443",
        "testnet-oracle-03.zephyrprotocol.com:443",
    ],
    oracle_public_key: "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMdjZLVtXH/nK3L+fXyaquZFrkHpKimc\n681dPqESb8CCZrckTyd3O0xGegU8dVIFUWM8mzylv09zlgrzigkfedECAwEAAQ==\n-----END PUBLIC KEY-----\n",
    governance_wallet: "ZPHSjoq9e8pB41HgzKLJ94HPWN9eKhZhqYdFrvf51KUjcevE8SUhh8CYw65g5KYDBqaUsZZLu1NhnL3CvGikQGFEjdGV1hNzVL5",
    governance_wallet_2: "ZPHSjoq9e8pB41HgzKLJ94HPWN9eKhZhqYdFrvf51KUjcevE8SUhh8CYw65g5KYDBqaUsZZLu1NhnL3CvGikQGFEjdGV1hNzVL5",
};

/// All statically configured networks.
pub const ALL_NETWORKS: [Network; 4] = [
    Network::Mainnet,
    Network::Testnet,
    Network::Stagenet,
    Network::Fakechain,
];
