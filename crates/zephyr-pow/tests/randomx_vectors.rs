//! RandomX parity for `zephyr-pow`.
//!
//! * The four official tevador/RandomX light mode vectors
//!   (`RandomX/src/tests/tests.cpp`, commit `102f8acf`, the commit
//!   `../reference/zephyr` pins as `external/randomx`), including a key
//!   change, prove the backend computes the exact RandomX v1 function.
//! * `check_hash` reproduces `TEST(difficulty, check_hash)` from
//!   `../reference/zephyr/tests/unit_tests/difficulty.cpp`.
//! * A real captured Zephyr block is hashed with the id of its real seed
//!   block (`rx_seedheight`) taken from the captured header window.

use std::path::PathBuf;

use serde_json::Value;
use zephyr_pow::{
    check_hash, rx_seedheight, to_hex, Hash32, PowError, RandomXPowVerifier, RandomXVmCache,
};
use zephyr_primitives::Block;

fn key(text: &str) -> Hash32 {
    // The reference vectors key RandomX with short ASCII strings; a node
    // always uses a 32 byte block id. The cache API takes 32 bytes, so the
    // vectors go through the raw library path below.
    let mut out = [0_u8; 32];
    out[..text.len()].copy_from_slice(text.as_bytes());
    out
}

fn hex32(text: &str) -> Hash32 {
    let bytes = zephyr_primitives::decode_hex(text).expect("hex");
    Hash32::try_from(bytes.as_slice()).expect("32 bytes")
}

/// Hash with the raw `randomx-rs` API and a key of arbitrary length, the way
/// `calcStringHash` in the RandomX test suite does.
fn raw_hash(key: &str, input: &str) -> String {
    use randomx_rs::{RandomXCache, RandomXFlag, RandomXVM};
    let flags = RandomXFlag::get_recommended_flags();
    let cache = RandomXCache::new(flags, key.as_bytes()).expect("cache");
    let vm = RandomXVM::new(flags, Some(cache), None).expect("vm");
    to_hex(&vm.calculate_hash(input.as_bytes()).expect("hash"))
}

#[test]
fn official_randomx_vectors() {
    let lorem = "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua";
    for (k, input, expected) in [
        (
            "test key 000",
            "This is a test",
            "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
        ),
        (
            "test key 000",
            "Lorem ipsum dolor sit amet",
            "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
        ),
        (
            "test key 000",
            lorem,
            "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
        ),
        (
            "test key 001",
            lorem,
            "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
        ),
    ] {
        assert_eq!(raw_hash(k, input), expected, "{k} / {input}");
    }
}

/// The bounded cache agrees with a fresh VM, rolls over to a new seed, and
/// never keeps more than two seeds.
#[test]
fn vm_cache_rolls_over_between_two_epochs() {
    use randomx_rs::{RandomXCache, RandomXFlag, RandomXVM};
    let cache = RandomXVmCache::new();
    let seeds = [key("seed a"), key("seed b"), key("seed c")];
    let blob = b"zephyr hashing blob";
    let flags = RandomXFlag::get_recommended_flags();
    for seed in &seeds {
        let expected = {
            let raw = RandomXCache::new(flags, seed).expect("cache");
            let vm = RandomXVM::new(flags, Some(raw), None).expect("vm");
            vm.calculate_hash(blob).expect("hash")
        };
        assert_eq!(cache.hash(seed, blob).expect("hash").to_vec(), expected);
    }
    assert_eq!(cache.cached_seeds(), vec![seeds[2], seeds[1]]);
    // Touching seed b makes seed c the eviction candidate.
    cache.hash(&seeds[1], blob).expect("hash");
    assert_eq!(cache.cached_seeds(), vec![seeds[1], seeds[2]]);
    // Hashing from several threads at once shares the cached seed.
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                cache.hash(&seeds[1], blob).expect("hash");
            });
        }
    });
    assert_eq!(cache.cached_seeds().len(), 2);
}

/// `MKHASH(high, low)`: `uint256::max / (high << 64 | low)`, little endian.
fn mkhash(high: u64, low: u64) -> Hash32 {
    let target = (u128::from(high) << 64) | u128::from(low);
    // Long division of 2^256 - 1 by a 128 bit target, one bit at a time.
    let mut quotient = [0_u8; 32];
    let mut remainder = 0_u128;
    for bit in (0..256).rev() {
        // remainder = remainder * 2 + 1 (every dividend bit is one).
        let carry_bit = remainder >> 127 == 1;
        remainder = (remainder << 1) | 1;
        if carry_bit || remainder >= target {
            remainder = remainder.wrapping_sub(target);
            quotient[bit / 8] |= 1 << (bit % 8);
        }
    }
    quotient
}

fn mkdiff(high: u64, low: u64) -> u128 {
    (u128::from(high) << 64) | u128::from(low)
}

#[test]
fn check_hash_matches_the_reference_unit_test() {
    assert!(check_hash(&mkhash(0, 1), mkdiff(0, 1)));
    assert!(!check_hash(&mkhash(0, 1), mkdiff(0, 2)));
    assert!(check_hash(
        &mkhash(0, 0xffffffffffffffff),
        mkdiff(0, 0xffffffffffffffff)
    ));
    assert!(!check_hash(&mkhash(0, 0xffffffffffffffff), mkdiff(1, 0)));
    assert!(check_hash(&mkhash(1, 1), mkdiff(1, 1)));
    assert!(!check_hash(&mkhash(1, 1), mkdiff(1, 2)));
    assert!(check_hash(
        &mkhash(0xffffffffffffffff, 1),
        mkdiff(0xffffffffffffffff, 1)
    ));
    assert!(!check_hash(
        &mkhash(0xffffffffffffffff, 1),
        mkdiff(0xffffffffffffffff, 2)
    ));
}

fn vectors(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

/// The RandomX hash of captured block 637602, keyed by the id of block
/// 636928 (`rx_seedheight(637602)`), both from the C++ capture.
///
/// The capture node runs a fixed difficulty of one and its restricted RPC
/// does not expose `pow_hash`, so the expected hash below was computed by
/// this backend and is pinned as a regression value. What ties it to C++ is
/// the input: the hashing blob reproduces the captured C++ block id, the seed
/// is the captured C++ id at the C++ seed height, and the RandomX function
/// itself is pinned by `official_randomx_vectors`.
#[test]
fn real_zephyr_block_hashes_with_its_seed_block() {
    const HEIGHT: u64 = 637_602;
    const POW_HASH: &str = "e2e2b37acdfe8c859478b88fcd55ed6f704fec622f709b6f46799a887622ee77";
    let blocks = vectors("devnet_blocks.json");
    let captured = blocks["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .find(|block| block["height"].as_u64() == Some(HEIGHT))
        .expect("captured block");
    let blob =
        zephyr_primitives::decode_hex(captured["blob"].as_str().expect("blob")).expect("hex");
    let block = Block::from_bytes(&blob).expect("block");
    assert_eq!(
        to_hex(&block.id()),
        captured["hash"].as_str().expect("hash")
    );

    let seed_height = rx_seedheight(HEIGHT);
    assert_eq!(seed_height, 636_928);
    let window = vectors("devnet_ma_window.json");
    let seed = window["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .find(|header| header["height"].as_u64() == Some(seed_height))
        .map(|header| hex32(header["hash"].as_str().expect("hash")))
        .expect("seed header");

    let verifier = RandomXPowVerifier::new(move |height| (height == seed_height).then_some(seed));
    let hashing_blob = block.hashing_blob();
    let pow_hash = verifier.pow_hash(&hashing_blob, HEIGHT).expect("pow hash");
    assert_eq!(to_hex(&pow_hash), POW_HASH);
    // The captured chain accepted the block at difficulty one.
    assert_eq!(
        verifier.verify_height(&hashing_blob, 1, HEIGHT),
        Ok(pow_hash)
    );
    // A difficulty the hash cannot meet is refused with the hash attached.
    let impossible = u128::MAX;
    assert!(matches!(
        verifier.verify_height(&hashing_blob, impossible, HEIGHT),
        Err(PowError::InsufficientWork { .. })
    ));
    // Any other seed height is unknown to this source.
    assert_eq!(
        verifier.pow_hash(&hashing_blob, 100),
        Err(PowError::SeedUnavailable {
            height: 100,
            seed_height: 0
        })
    );
}
