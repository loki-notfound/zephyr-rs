//! Proof of work backend selection.
//!
//! With the `randomx` Cargo feature this module wires the isolated
//! `zephyr-pow` crate into the node: it implements [`PowVerifier`] for
//! `zephyr_pow::RandomXPowVerifier` (the orphan rule allows the impl here,
//! where the trait lives, and keeps `zephyr-pow` free of a dependency on this
//! crate) and builds a verifier whose seed block ids come from a
//! [`NodeStore`]. Without the feature the module only reports that no
//! RandomX backend is compiled in.
//!
//! [`PowVerifier`]: crate::validator::PowVerifier
//! [`NodeStore`]: crate::storage::NodeStore

/// Whether this build carries the RandomX backend.
pub const RANDOMX_ENABLED: bool = cfg!(feature = "randomx");

#[cfg(feature = "randomx")]
mod randomx {
    use std::sync::Arc;

    use zephyr_pow::{rx_seedheight, PowError, RandomXPowVerifier};

    use crate::storage::{Hash32, NodeStore};
    use crate::validator::{PowVerifier, ValidationError};

    fn pow_error(error: PowError) -> ValidationError {
        ValidationError::PowFailed(error.to_string())
    }

    impl PowVerifier for RandomXPowVerifier {
        fn verify(
            &self,
            hashing_blob: &[u8],
            difficulty: u64,
            height: u64,
        ) -> Result<(), ValidationError> {
            self.verify_height(hashing_blob, u128::from(difficulty), height)
                .map(|_| ())
                .map_err(pow_error)
        }

        fn seed_height(&self, height: u64) -> Option<u64> {
            Some(rx_seedheight(height))
        }

        fn verify_with_seed(
            &self,
            hashing_blob: &[u8],
            difficulty: u64,
            _height: u64,
            seed_hash: &Hash32,
        ) -> Result<(), ValidationError> {
            self.verify_seeded(hashing_blob, u128::from(difficulty), seed_hash)
                .map(|_| ())
                .map_err(pow_error)
        }
    }

    /// A RandomX verifier whose seed block ids are read from `store`.
    ///
    /// `get_block_longhash` keys RandomX with
    /// `get_pending_block_id_by_height(rx_seedheight(height))`. During sync
    /// and while a reorganisation commits the alternative chain block by
    /// block, the store holds exactly the chain the block extends, so the
    /// lookup returns the same id the reference node uses.
    #[must_use]
    pub fn store_verifier(store: Arc<NodeStore>) -> RandomXPowVerifier {
        RandomXPowVerifier::new(move |height| store.get_block_hash(height).ok())
    }
}

#[cfg(feature = "randomx")]
pub use randomx::store_verifier;
#[cfg(feature = "randomx")]
pub use zephyr_pow::{check_hash, rx_seedheight, RandomXPowVerifier, RandomXVmCache};
