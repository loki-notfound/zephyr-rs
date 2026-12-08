//! Isolated RandomX proof of work verification for Zephyr.
//!
//! This is the only workspace crate that links C++ code. It wraps
//! `Cuprate/randomx-rs` (rev `76c2385`), which builds the reference
//! tevador/RandomX sources at commit `102f8acf`, the exact commit
//! `../reference/zephyr` pins as its `external/randomx` submodule. Every
//! other workspace crate stays pure Rust; `zephyr-node` only pulls this crate
//! in behind its optional `randomx` Cargo feature. The crate itself keeps
//! `#![forbid(unsafe_code)]`: all FFI lives inside `randomx-rs`.
//!
//! The consensus rules mirrored here, all from `../reference/zephyr`:
//!
//! - `get_block_longhash` (`src/cryptonote_core/cryptonote_tx_utils.cpp`)
//!   hashes the block hashing blob with RandomX at every height, keyed by the
//!   id of the block at [`rx_seedheight`]. Zephyr has no CryptoNight era.
//! - `rx_seedheight` (`src/crypto/rx-slow-hash.c`) with
//!   `SEEDHASH_EPOCH_BLOCKS = 2048` and `SEEDHASH_EPOCH_LAG = 64`.
//! - `check_hash` (`src/cryptonote_basic/difficulty.cpp`): the 256 bit little
//!   endian hash times the difficulty must fit in 256 bits.
//!
//! Verification runs RandomX in light mode: one 256 MiB cache per seed and
//! no 2 GiB dataset. [`RandomXVmCache`] keeps at most two seeds (the current
//! and the next or previous epoch) and evicts the least recently used one
//! when the seed block hash changes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use randomx_rs::{RandomXCache, RandomXFlag, RandomXVM};
use thiserror::Error;

/// `SEEDHASH_EPOCH_BLOCKS`: blocks per RandomX key epoch.
pub const SEEDHASH_EPOCH_BLOCKS: u64 = 2048;
/// `SEEDHASH_EPOCH_LAG`: blocks a new key waits before it takes effect.
pub const SEEDHASH_EPOCH_LAG: u64 = 64;
/// Number of seeds kept by the default [`RandomXVmCache`].
pub const RX_SEEDS_CACHED: usize = 2;
/// Size of a RandomX hash and of a seed hash.
pub const HASH_SIZE: usize = 32;

/// A 32 byte hash.
pub type Hash32 = [u8; HASH_SIZE];

/// Errors returned by the proof of work backend.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PowError {
    /// The RandomX library refused to build a cache or a VM, or to hash.
    #[error("RandomX error: {0}")]
    RandomX(String),
    /// The seed block id for a height could not be resolved.
    #[error("RandomX seed block at height {seed_height} is unknown (block height {height})")]
    SeedUnavailable {
        /// Height of the block being verified.
        height: u64,
        /// Seed height from `rx_seedheight`.
        seed_height: u64,
    },
    /// The proof of work hash does not meet the difficulty target.
    #[error("proof of work {pow_hash} does not meet difficulty {difficulty}")]
    InsufficientWork {
        /// Lower case hex of the RandomX hash.
        pow_hash: String,
        /// Difficulty the block had to meet.
        difficulty: u128,
    },
}

/// `rx_seedheight`: the height whose block id keys RandomX at `height`.
///
/// Heights up to `SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG` use the genesis
/// block. Later heights use the last epoch boundary at least
/// `SEEDHASH_EPOCH_LAG + 1` blocks back.
#[must_use]
pub const fn rx_seedheight(height: u64) -> u64 {
    if height <= SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG {
        0
    } else {
        (height - SEEDHASH_EPOCH_LAG - 1) & !(SEEDHASH_EPOCH_BLOCKS - 1)
    }
}

/// `rx_seedheights`: the seed height for `height` and the one that takes
/// over `SEEDHASH_EPOCH_LAG` blocks later.
#[must_use]
pub const fn rx_seedheights(height: u64) -> (u64, u64) {
    (
        rx_seedheight(height),
        rx_seedheight(height + SEEDHASH_EPOCH_LAG),
    )
}

/// Whether `height` is a RandomX epoch boundary.
#[must_use]
pub const fn is_seed_height(height: u64) -> bool {
    height % SEEDHASH_EPOCH_BLOCKS == 0
}

/// `check_hash`: whether `hash` meets `difficulty`.
///
/// The hash is a 256 bit little endian integer. It meets the difficulty when
/// `hash * difficulty` still fits in 256 bits, which is exactly what both
/// `check_hash_64` (difficulty below `2^64`) and the full width
/// `check_hash_128` compute. The product is formed in 384 bit schoolbook
/// arithmetic, so no input can overflow. A zero difficulty passes, as it does
/// in C++.
#[must_use]
pub fn check_hash(hash: &Hash32, difficulty: u128) -> bool {
    let mut words = [0_u64; 4];
    for (word, chunk) in words.iter_mut().zip(hash.chunks_exact(8)) {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(chunk);
        *word = u64::from_le_bytes(bytes);
    }
    let factors = [difficulty as u64, (difficulty >> 64) as u64];
    let mut product = [0_u64; 6];
    for (i, &word) in words.iter().enumerate() {
        let mut carry = 0_u128;
        for (j, &factor) in factors.iter().enumerate() {
            let sum = u128::from(product[i + j]) + u128::from(word) * u128::from(factor) + carry;
            product[i + j] = sum as u64;
            carry = sum >> 64;
        }
        let mut k = i + factors.len();
        while carry != 0 && k < product.len() {
            let sum = u128::from(product[k]) + carry;
            product[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
    }
    product[4] == 0 && product[5] == 0
}

/// Lower case hex of a hash, for error messages.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Light mode flags: the CPU specific recommendations (JIT, hardware AES,
/// Argon2 SIMD) without the full dataset or large pages.
fn light_flags() -> RandomXFlag {
    RandomXFlag::get_recommended_flags()
        & !(RandomXFlag::FLAG_FULL_MEM | RandomXFlag::FLAG_LARGE_PAGES)
}

fn randomx_error(error: impl core::fmt::Display) -> PowError {
    PowError::RandomX(error.to_string())
}

/// One seed: its light cache and a pool of VMs bound to it.
struct SeedVm {
    seed: Hash32,
    cache: RandomXCache,
    /// Idle VMs. A VM is `Send` but not `Sync`, so each hash checks one out
    /// and returns it, letting several threads hash with the same seed.
    vms: Mutex<Vec<RandomXVM>>,
}

impl SeedVm {
    fn new(flags: RandomXFlag, seed: Hash32) -> Result<Self, PowError> {
        let cache = RandomXCache::new(flags, &seed).map_err(randomx_error)?;
        Ok(Self {
            seed,
            cache,
            vms: Mutex::new(Vec::new()),
        })
    }

    fn hash(&self, flags: RandomXFlag, blob: &[u8]) -> Result<Hash32, PowError> {
        let idle = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let vm = match idle {
            Some(vm) => vm,
            None => RandomXVM::new(flags, Some(self.cache.clone()), None).map_err(randomx_error)?,
        };
        let result = vm.calculate_hash(blob).map_err(randomx_error);
        self.vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(vm);
        let bytes = result?;
        Hash32::try_from(bytes.as_slice())
            .map_err(|_| PowError::RandomX(format!("RandomX returned {} bytes", bytes.len())))
    }
}

/// A thread safe, bounded, light mode RandomX cache keyed by seed hash.
///
/// It holds at most `capacity` seeds (two by default, about 512 MiB at the
/// peak and 256 MiB per seed). Asking for a seed that is not cached builds a
/// new light cache and evicts the least recently used seed, so the cache
/// rolls over by itself when the chain crosses an epoch boundary or when a
/// reorganisation needs the previous key.
pub struct RandomXVmCache {
    flags: RandomXFlag,
    capacity: usize,
    seeds: Mutex<VecDeque<Arc<SeedVm>>>,
}

impl core::fmt::Debug for RandomXVmCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RandomXVmCache")
            .field("flags", &self.flags)
            .field("capacity", &self.capacity)
            .field("seeds", &self.cached_seeds().len())
            .finish()
    }
}

impl Default for RandomXVmCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RandomXVmCache {
    /// A light mode cache holding [`RX_SEEDS_CACHED`] seeds.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(RX_SEEDS_CACHED)
    }

    /// A light mode cache holding at most `capacity` seeds (at least one).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            flags: light_flags(),
            capacity: capacity.max(1),
            seeds: Mutex::new(VecDeque::new()),
        }
    }

    /// Maximum number of seeds kept.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Cached seeds, most recently used first.
    #[must_use]
    pub fn cached_seeds(&self) -> Vec<Hash32> {
        self.seeds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|entry| entry.seed)
            .collect()
    }

    fn entry(&self, seed: &Hash32) -> Result<Arc<SeedVm>, PowError> {
        {
            let mut seeds = self.seeds.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(position) = seeds.iter().position(|entry| entry.seed == *seed) {
                let entry = seeds.remove(position).expect("position is in range");
                seeds.push_front(Arc::clone(&entry));
                return Ok(entry);
            }
        }
        // Building a light cache runs Argon2 over 256 MiB; do it without
        // holding the lock so hashing with the other seed is not blocked.
        let built = Arc::new(SeedVm::new(self.flags, *seed)?);
        let mut seeds = self.seeds.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(position) = seeds.iter().position(|entry| entry.seed == *seed) {
            // Another thread built the same seed meanwhile; keep one copy.
            let entry = seeds.remove(position).expect("position is in range");
            seeds.push_front(Arc::clone(&entry));
            return Ok(entry);
        }
        seeds.push_front(Arc::clone(&built));
        seeds.truncate(self.capacity);
        Ok(built)
    }

    /// `rx_slow_hash`: the RandomX hash of `blob` keyed by `seed`.
    pub fn hash(&self, seed: &Hash32, blob: &[u8]) -> Result<Hash32, PowError> {
        self.entry(seed)?.hash(self.flags, blob)
    }
}

/// Resolves the id of the block at a seed height.
pub type SeedHashSource = Arc<dyn Fn(u64) -> Option<Hash32> + Send + Sync>;

/// RandomX proof of work verifier for Zephyr blocks.
///
/// It resolves the seed block id at `rx_seedheight(height)` through a
/// [`SeedHashSource`] (for a node, a lookup into its block store), hashes the
/// block hashing blob in light mode, and applies [`check_hash`].
/// `zephyr-node` implements its `PowVerifier` trait for this type behind the
/// `randomx` feature.
pub struct RandomXPowVerifier {
    cache: RandomXVmCache,
    seeds: SeedHashSource,
}

impl core::fmt::Debug for RandomXPowVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RandomXPowVerifier")
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

impl RandomXPowVerifier {
    /// A verifier with a default two seed light cache.
    pub fn new(seeds: impl Fn(u64) -> Option<Hash32> + Send + Sync + 'static) -> Self {
        Self::with_cache(RandomXVmCache::new(), Arc::new(seeds))
    }

    /// A verifier over an explicit cache and seed source.
    #[must_use]
    pub fn with_cache(cache: RandomXVmCache, seeds: SeedHashSource) -> Self {
        Self { cache, seeds }
    }

    /// The underlying VM cache.
    #[must_use]
    pub fn cache(&self) -> &RandomXVmCache {
        &self.cache
    }

    /// The seed block id that keys RandomX at `height`.
    pub fn seed_hash(&self, height: u64) -> Result<Hash32, PowError> {
        let seed_height = rx_seedheight(height);
        (self.seeds)(seed_height).ok_or(PowError::SeedUnavailable {
            height,
            seed_height,
        })
    }

    /// `get_block_longhash` for a block at `height`.
    pub fn pow_hash(&self, hashing_blob: &[u8], height: u64) -> Result<Hash32, PowError> {
        let seed = self.seed_hash(height)?;
        self.cache.hash(&seed, hashing_blob)
    }

    /// Hash `hashing_blob` with an explicit seed and check it against
    /// `difficulty`. Returns the proof of work hash on success.
    ///
    /// Used for blocks of an alternative chain, whose seed may be a block of
    /// that chain rather than of the stored one (`get_altblock_longhash`).
    pub fn verify_seeded(
        &self,
        hashing_blob: &[u8],
        difficulty: u128,
        seed: &Hash32,
    ) -> Result<Hash32, PowError> {
        let pow_hash = self.cache.hash(seed, hashing_blob)?;
        if check_hash(&pow_hash, difficulty) {
            Ok(pow_hash)
        } else {
            Err(PowError::InsufficientWork {
                pow_hash: to_hex(&pow_hash),
                difficulty,
            })
        }
    }

    /// Resolve the seed for `height`, hash, and check `difficulty`. Returns
    /// the proof of work hash on success.
    pub fn verify_height(
        &self,
        hashing_blob: &[u8],
        difficulty: u128,
        height: u64,
    ) -> Result<Hash32, PowError> {
        let seed = self.seed_hash(height)?;
        self.verify_seeded(hashing_blob, difficulty, &seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_height_matches_the_reference_formula() {
        for height in [0, 1, 2048, 2111, 2112, 2113, 4160, 4161, 637_602] {
            let expected = if height <= 2048 + 64 {
                0
            } else {
                (height - 64 - 1) & !(2048 - 1)
            };
            assert_eq!(rx_seedheight(height), expected, "{height}");
        }
        assert_eq!(rx_seedheights(2112), (0, 2048));
        assert!(is_seed_height(4096) && !is_seed_height(4097));
    }

    #[test]
    fn check_hash_rejects_overflowing_products() {
        let mut hash = [0_u8; 32];
        hash[31] = 0x80;
        // 2^255 * 1 fits in 256 bits, 2^255 * 2 = 2^256 does not.
        assert!(check_hash(&hash, 1));
        assert!(!check_hash(&hash, 2));
        hash[31] = 0x7f;
        assert!(check_hash(&hash, 2));
        assert!(!check_hash(&hash, 3));
        assert!(check_hash(&[0xff; 32], 1));
        assert!(!check_hash(&[0xff; 32], 2));
        assert!(check_hash(&[0xff; 32], 0));
        assert!(check_hash(&[0; 32], u128::MAX));
    }
}
