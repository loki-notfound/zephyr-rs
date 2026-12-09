//! Consensus checkpoints, mirroring `cryptonote::checkpoints`.
//!
//! A checkpoint pins the block id at a height. Two rules follow from it,
//! exactly as in `Blockchain::handle_block_to_main_chain` and
//! `Blockchain::handle_alternative_block`:
//!
//! - A block at a checkpoint height must carry the checkpoint id
//!   ([`Checkpoints::check_block`]).
//! - A reorganisation may not replace a block at or below the highest
//!   checkpoint the local chain has already reached
//!   ([`Checkpoints::is_alternative_block_allowed`]).
//!
//! The hardcoded table comes from `zephyr_primitives::checkpoints`. On
//! mainnet, operators may add deeper anchors with `checkpoints.json` in the
//! data directory, the same file and format the C++ daemon reads
//! (`load_checkpoints_from_json`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use zephyr_primitives::{checkpoints_for, decode_hex_array, Network};

use crate::storage::{to_hex, Hash32};

/// Errors raised while building a checkpoint set.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    /// A checkpoint hash is not 32 bytes of hex.
    #[error("checkpoint at height {height} has an invalid hash {hash:?}")]
    InvalidHash {
        /// Checkpoint height.
        height: u64,
        /// Offending text.
        hash: String,
    },
    /// Two checkpoints disagree on the id at one height.
    #[error("checkpoint at height {0} already exists with a different hash")]
    Conflict(u64),
    /// The checkpoint file could not be read or parsed.
    #[error("cannot load checkpoints from {path}: {reason}")]
    File {
        /// File path.
        path: String,
        /// Reason.
        reason: String,
    },
}

/// A set of `(height, block id)` checkpoints. Cloning is cheap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checkpoints {
    points: Arc<BTreeMap<u64, Hash32>>,
}

#[derive(Deserialize)]
struct HashLine {
    height: u64,
    hash: String,
}

#[derive(Deserialize)]
struct HashFile {
    #[serde(default)]
    hashlines: Vec<HashLine>,
}

impl Checkpoints {
    /// An empty set: no height is pinned.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The hardcoded checkpoints of `network`
    /// (`init_default_checkpoints`).
    #[must_use]
    pub fn for_network(network: Network) -> Self {
        let mut points = BTreeMap::new();
        for (height, hash) in checkpoints_for(network) {
            // The table is checked by unit tests; a malformed entry would be
            // a build defect, so it is skipped rather than panicking.
            if let Some(id) = decode_hex_array::<32>(hash) {
                points.insert(*height, id);
            }
        }
        Self {
            points: Arc::new(points),
        }
    }

    /// Add one checkpoint (`add_checkpoint`). A different id at an existing
    /// height is a conflict.
    pub fn add(&mut self, height: u64, hash: &str) -> Result<(), CheckpointError> {
        let id = decode_hex_array::<32>(hash).ok_or_else(|| CheckpointError::InvalidHash {
            height,
            hash: hash.to_owned(),
        })?;
        let points = Arc::make_mut(&mut self.points);
        match points.get(&height) {
            Some(existing) if *existing != id => Err(CheckpointError::Conflict(height)),
            _ => {
                points.insert(height, id);
                Ok(())
            }
        }
    }

    /// Merge `hashlines` from a C++ `checkpoints.json` text
    /// (`load_checkpoints_from_json`). Like the reference, entries at or
    /// below the highest checkpoint already present are ignored. Returns
    /// the number of checkpoints added.
    pub fn merge_json(&mut self, text: &str) -> Result<usize, CheckpointError> {
        let file: HashFile = serde_json::from_str(text).map_err(|error| CheckpointError::File {
            path: "<json>".to_owned(),
            reason: error.to_string(),
        })?;
        let previous_max = self.max_height();
        let mut added = 0;
        for line in file.hashlines {
            if previous_max.is_some_and(|max| line.height <= max) {
                continue;
            }
            self.add(line.height, &line.hash)?;
            added += 1;
        }
        Ok(added)
    }

    /// Merge `path` when it exists. A missing file is not an error, as in
    /// the reference.
    pub fn merge_json_file(&mut self, path: &Path) -> Result<usize, CheckpointError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => {
                return Err(CheckpointError::File {
                    path: path.display().to_string(),
                    reason: error.to_string(),
                })
            }
        };
        self.merge_json(&text).map_err(|error| match error {
            CheckpointError::File { reason, .. } => CheckpointError::File {
                path: path.display().to_string(),
                reason,
            },
            other => other,
        })
    }

    /// The hardcoded checkpoints of `network` plus, on mainnet, the
    /// operator file `<data_dir>/checkpoints.json`. The C++ daemon only
    /// sets the checkpoint file path on mainnet.
    pub fn load(network: Network, data_dir: &Path) -> Result<Self, CheckpointError> {
        let mut checkpoints = Self::for_network(network);
        if network == Network::Mainnet {
            checkpoints.merge_json_file(&data_dir.join(zephyr_primitives::JSON_HASH_FILE_NAME))?;
        }
        Ok(checkpoints)
    }

    /// Whether no height is pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// Number of checkpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.points.len()
    }

    /// The pinned id at `height`, if any.
    #[must_use]
    pub fn get(&self, height: u64) -> Option<&Hash32> {
        self.points.get(&height)
    }

    /// The highest checkpoint height (`get_max_height`), if any.
    #[must_use]
    pub fn max_height(&self) -> Option<u64> {
        self.points.keys().next_back().copied()
    }

    /// `check_block`: true when `height` is not a checkpoint or `id` is the
    /// pinned id.
    #[must_use]
    pub fn check_block(&self, height: u64, id: &Hash32) -> bool {
        self.points.get(&height).is_none_or(|pinned| pinned == id)
    }

    /// Describe a checkpoint mismatch for an error message.
    #[must_use]
    pub fn mismatch(&self, height: u64, id: &Hash32) -> Option<String> {
        let pinned = self.points.get(&height)?;
        (pinned != id).then(|| {
            format!(
                "block {} at height {height} does not match checkpoint {}",
                to_hex(id),
                to_hex(pinned)
            )
        })
    }

    /// `is_alternative_block_allowed`: whether a block at `block_height` may
    /// join an alternative chain while the local chain has
    /// `blockchain_height` blocks (tip height plus one). A block at or below
    /// the highest checkpoint not above `blockchain_height` is refused, and
    /// so is height zero.
    #[must_use]
    pub fn is_alternative_block_allowed(&self, blockchain_height: u64, block_height: u64) -> bool {
        if block_height == 0 {
            return false;
        }
        self.highest_reached(blockchain_height)
            .is_none_or(|checkpoint_height| checkpoint_height < block_height)
    }

    /// The highest checkpoint height not above `blockchain_height`: the one
    /// [`Self::is_alternative_block_allowed`] enforces.
    #[must_use]
    pub fn highest_reached(&self, blockchain_height: u64) -> Option<u64> {
        self.points
            .range(..=blockchain_height)
            .next_back()
            .map(|(height, _)| *height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn mainnet_pins_the_recomputed_genesis_block() {
        let store = crate::NodeStore::in_memory().unwrap();
        let genesis = store.seed_genesis(Network::Mainnet).unwrap();
        let checkpoints = Checkpoints::for_network(Network::Mainnet);
        assert_eq!(checkpoints.get(0), Some(&genesis));
        assert!(checkpoints.check_block(0, &genesis));
        assert!(!checkpoints.check_block(0, &[7; 32]));
        assert!(Checkpoints::for_network(Network::Fakechain).is_empty());
    }

    #[test]
    fn check_block_and_alternative_rules_match_the_reference() {
        let mut checkpoints = Checkpoints::none();
        checkpoints.add(100, A).unwrap();
        checkpoints.add(200, B).unwrap();
        let a = decode_hex_array::<32>(A).unwrap();
        assert!(checkpoints.check_block(100, &a));
        assert!(!checkpoints.check_block(200, &a));
        assert!(checkpoints.check_block(150, &a));
        assert!(checkpoints.mismatch(200, &a).is_some());

        // Before the first checkpoint every alternative block is allowed.
        assert!(checkpoints.is_alternative_block_allowed(50, 10));
        // Chain past 100 but below 200: the checkpoint at 100 is binding.
        assert!(!checkpoints.is_alternative_block_allowed(150, 100));
        assert!(!checkpoints.is_alternative_block_allowed(150, 99));
        assert!(checkpoints.is_alternative_block_allowed(150, 101));
        // Chain past 200: the checkpoint at 200 is binding.
        assert!(!checkpoints.is_alternative_block_allowed(300, 150));
        assert!(checkpoints.is_alternative_block_allowed(300, 201));
        assert!(!checkpoints.is_alternative_block_allowed(300, 0));
    }

    #[test]
    fn json_file_follows_load_checkpoints_from_json() {
        let mut checkpoints = Checkpoints::none();
        checkpoints.add(100, A).unwrap();
        let text = format!(
            r#"{{"hashlines":[{{"height":50,"hash":"{B}"}},{{"height":300,"hash":"{B}"}}]}}"#
        );
        assert_eq!(checkpoints.merge_json(&text).unwrap(), 1);
        assert!(checkpoints.get(50).is_none(), "below the previous max");
        assert_eq!(checkpoints.max_height(), Some(300));
        assert!(matches!(
            checkpoints.add(300, A),
            Err(CheckpointError::Conflict(300))
        ));
        assert!(checkpoints.merge_json("not json").is_err());
        assert!(matches!(
            checkpoints.merge_json(r#"{"hashlines":[{"height":900,"hash":"zz"}]}"#),
            Err(CheckpointError::InvalidHash { height: 900, .. })
        ));
        let missing = std::env::temp_dir().join("zephyr-no-such-checkpoints.json");
        assert_eq!(checkpoints.merge_json_file(&missing).unwrap(), 0);
    }
}
