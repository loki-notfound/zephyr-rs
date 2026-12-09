//! Hardcoded consensus checkpoints, extracted from
//! `../reference/zephyr/src/checkpoints/checkpoints.cpp`.
//!
//! `checkpoints::init_default_checkpoints` in the C++ reference
//! (`ZephyrProtocol/zephyr` v2.3.0, HF11) adds **no** active checkpoint for
//! any network: every `ADD_CHECKPOINT2` line is commented out, and the
//! commented mainnet entries (heights 1 and 10) are inherited Monero block
//! ids that do not belong to the Zephyr chain. The DNS checkpoint lists are
//! empty as well, and `blocks/checkpoints.dat` only carries fast sync hash
//! of hashes, which never reject a block.
//!
//! The tables below therefore pin only the genesis block, whose id follows
//! from `GENESIS_TX` and `GENESIS_NONCE` in `cryptonote_config.h` (the node
//! test suite recomputes it). Operators add deeper anchors exactly like the
//! C++ daemon does, with a `checkpoints.json` file in the mainnet data
//! directory (`JSON_HASH_FILE_NAME`). Never add an entry here that was not
//! read from the reference source or recomputed from it.

use crate::network::Network;

/// Mainnet checkpoints as `(height, block id hex)`, sorted by height.
pub const MAINNET_CHECKPOINTS: &[(u64, &str)] = &[(
    0,
    "f53afd86c39b60858bd5fc9ea9f4b8e688f79c2b0158b211463bb34494730505",
)];

/// Testnet checkpoints. The C++ table is empty (all entries commented out).
pub const TESTNET_CHECKPOINTS: &[(u64, &str)] = &[];

/// Stagenet checkpoints. The C++ table is empty (all entries commented out).
pub const STAGENET_CHECKPOINTS: &[(u64, &str)] = &[];

/// The hardcoded checkpoints of `network`. Fakechain has none.
#[must_use]
pub const fn checkpoints_for(network: Network) -> &'static [(u64, &'static str)] {
    match network {
        Network::Mainnet => MAINNET_CHECKPOINTS,
        Network::Testnet => TESTNET_CHECKPOINTS,
        Network::Stagenet => STAGENET_CHECKPOINTS,
        Network::Fakechain => &[],
    }
}

/// Name of the operator checkpoint file the C++ daemon reads from its data
/// directory on mainnet (`JSON_HASH_FILE_NAME`).
pub const JSON_HASH_FILE_NAME: &str = "checkpoints.json";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted_and_well_formed() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Stagenet,
            Network::Fakechain,
        ] {
            let table = checkpoints_for(network);
            for pair in table.windows(2) {
                assert!(pair[0].0 < pair[1].0, "{network} table is not sorted");
            }
            for (_, hash) in table {
                assert!(crate::decode_hex_array::<32>(hash).is_some(), "{hash}");
            }
        }
        assert_eq!(MAINNET_CHECKPOINTS[0].0, 0);
    }
}
