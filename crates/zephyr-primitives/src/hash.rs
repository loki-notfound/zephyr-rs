//! Keccak-256 hashing and the CryptoNote transaction tree hash.
//!
//! Zephyr, like Monero, derives every consensus hash from the original Keccak
//! permutation (not the NIST SHA3 construction). The C++ reference calls this
//! `cn_fast_hash`; the padding domain byte is `0x01`, which corresponds to
//! [`sha3::Keccak256`].

#[cfg(not(feature = "std"))]
use alloc::vec;

use sha3::{Digest, Keccak256};

/// A 32 byte consensus hash, mirroring `crypto::hash`.
pub type Hash = [u8; 32];

/// The all-zero hash, mirroring `crypto::null_hash`.
pub const NULL_HASH: Hash = [0_u8; 32];

/// Compute the Zephyr fast hash (original Keccak-256) of `data`.
///
/// This is byte-for-byte identical to `crypto::cn_fast_hash`.
pub fn cn_fast_hash(data: &[u8]) -> Hash {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Hash two consecutive 32 byte digests, matching `cn_fast_hash(pair, 64)`.
fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut data = [0_u8; 64];
    data[..32].copy_from_slice(left);
    data[32..].copy_from_slice(right);
    cn_fast_hash(&data)
}

/// Compute the CryptoNote transaction tree root.
///
/// This is a verbatim port of `crypto::tree_hash` in
/// `../reference/zephyr/src/crypto/tree-hash.c`, including the power-of-two
/// folding behaviour that is consensus critical.
pub fn tree_hash(hashes: &[Hash]) -> Hash {
    match hashes.len() {
        0 => NULL_HASH,
        1 => hashes[0],
        2 => hash_pair(&hashes[0], &hashes[1]),
        count => {
            let cnt = tree_hash_cnt(count);
            // `ints` starts zeroed as an extra protection against reading
            // uninitialised memory, exactly like the reference `calloc`.
            let mut ints = vec![NULL_HASH; cnt];

            ints[..2 * cnt - count].copy_from_slice(&hashes[..2 * cnt - count]);

            let mut j = 2 * cnt - count;
            let mut i = j;
            while j < cnt {
                ints[j] = hash_pair(&hashes[i], &hashes[i + 1]);
                i += 2;
                j += 1;
            }
            debug_assert_eq!(i, count);

            let mut cnt = cnt;
            while cnt > 2 {
                cnt >>= 1;
                let mut j = 0;
                let mut i = 0;
                while j < cnt {
                    ints[j] = hash_pair(&ints[i], &ints[i + 1]);
                    i += 2;
                    j += 1;
                }
            }

            hash_pair(&ints[0], &ints[1])
        }
    }
}

/// Round down to the largest power of two strictly below `count`.
///
/// Verbatim port of `tree_hash_cnt`; only called for `count >= 3`.
fn tree_hash_cnt(count: usize) -> usize {
    debug_assert!(count >= 3);
    let mut pow = 2_usize;
    while pow < count {
        pow <<= 1;
    }
    pow >> 1
}

/// Compute the hash of the concatenation of three 32 byte digests.
///
/// Used by the version 2 transaction hash: the transaction id is the Keccak
/// hash of `prefix_hash || rct_base_hash || rct_prunable_hash`.
pub fn hash_three(prefix: &Hash, base: &Hash, prunable: &Hash) -> Hash {
    let mut data = [0_u8; 96];
    data[..32].copy_from_slice(prefix);
    data[32..64].copy_from_slice(base);
    data[64..].copy_from_slice(prunable);
    cn_fast_hash(&data)
}
