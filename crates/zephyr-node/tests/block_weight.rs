//! Exact C++ block weight, transaction weight, and reward penalty parity
//! (Mainnet block 62239).
//!
//! Mainnet block 62239 (`d622de7c...5da5da8`, major version 2, 6
//! transactions) is the first Mainnet block above the 300000 byte full
//! reward zone: the C++ node reports `block_weight = block_size = 303724`
//! and pays a governance output of `806327311156`. A node that summed bare
//! blob sizes instead of `get_transaction_weight` (blob size plus the
//! Bulletproof clawback of every transaction with more than two outputs)
//! saw a block inside the full reward zone, skipped the penalty, and
//! expected `806451577961`.
//!
//! The tests here pin:
//!
//! - the `get_block_reward` penalty and governance split of that block,
//! - a synthetic block of the same shape whose blob sizes stay inside the
//!   full reward zone while its C++ weight is 303724,
//! - the captured devnet block weights and long term weights reported by the
//!   reference node,
//! - the `update_next_cumulative_weight_limit` and
//!   `get_next_long_term_block_weight` rules, and the penalty at every hard
//!   fork version,
//! - the store side long term median cache against a naive median.

use zephyr_diff_oracle::Vectors;
use zephyr_djed::governance_reward;
use zephyr_node::difficulty::{
    block_weight_limits, block_weight_limits_for_store, full_reward_zone, median,
    next_long_term_block_weight, RollingMedian, FULL_REWARD_ZONE,
    LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE, SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR,
};
use zephyr_node::validator::MONEY_SUPPLY;
use zephyr_node::{block_reward, block_weight, from_hex, to_hex, BlockRecord, NodeStore};
use zephyr_primitives::rct::{EcdhInfo, RctSigBase, RctType};
use zephyr_primitives::{
    decode_hex, Block, BlockHeader, Network, Transaction, TransactionPrefix, TxIn, TxOut,
    TxOutTarget, Writer,
};

/// `block_size` and `block_weight` of Mainnet block 62239.
const BLOCK_62239_WEIGHT: u64 = 303_724;
/// Governance output of the Mainnet block 62239 miner transaction.
const BLOCK_62239_GOVERNANCE: u64 = 806_327_311_156;
/// The governance output a node expects when it skips the penalty.
const UNPENALIZED_GOVERNANCE: u64 = 806_451_577_961;
/// A base reward consistent with both governance values above: one twentieth
/// of it is `806451577961`, and one twentieth of its penalized value at
/// weight 303724 is `806327311156`.
const BLOCK_62239_BASE_REWARD: u64 = 16_129_031_559_220;
/// Bulletproof+ clawback of a 16 output transaction:
/// `(320 * 16 - 32 * (6 + 2 * 10)) * 4 / 5`.
const BPP_16_OUTPUT_CLAWBACK: u64 = 3_430;

fn vectors() -> Vectors {
    Vectors::locate().expect("vectors directory")
}

/// `already_generated_coins` whose emission curve base reward is `base`.
fn generated_for_base(base: u64) -> u64 {
    MONEY_SUPPLY - (base << 20)
}

#[test]
fn mainnet_block_62239_reward_penalty_matches_cpp() {
    let generated = generated_for_base(BLOCK_62239_BASE_REWARD);
    // The C++ `full_reward_zone` of a major version 2 block.
    assert_eq!(full_reward_zone(2), 300_000);
    // The 100 blocks before 62239 all sit far below the full reward zone,
    // so the median weight is clamped up to it.
    let previous = vec![20_000_u64; 100];
    let limits = block_weight_limits(&previous, None);
    assert_eq!(limits.median, 300_000);
    assert_eq!(limits.limit, 600_000);
    // Below the long term window the long term weight is the block weight.
    assert_eq!(
        limits.next_long_term_block_weight(BLOCK_62239_WEIGHT),
        BLOCK_62239_WEIGHT
    );

    // The exact C++ value: base * (2m - w) * w / m / m with 128 bit
    // intermediates.
    let penalized = block_reward(limits.median, BLOCK_62239_WEIGHT, generated).expect("reward");
    assert_eq!(penalized, 16_126_546_223_126);
    assert_eq!(governance_reward(penalized), BLOCK_62239_GOVERNANCE);

    // At or below the full reward zone there is no penalty: the value the
    // node expected when it weighed the block below 300000.
    let full = block_reward(limits.median, 300_000, generated).expect("reward");
    assert_eq!(full, BLOCK_62239_BASE_REWARD);
    assert_eq!(governance_reward(full), UNPENALIZED_GOVERNANCE);
    assert_eq!(
        UNPENALIZED_GOVERNANCE - BLOCK_62239_GOVERNANCE,
        124_266_805,
        "the delta of the reported mismatch"
    );
}

/// A version 2 RingCT transaction with one ring input and `outputs` tagged
/// outputs, a Bulletproof+ proof of `rounds` L/R entries, padded through its
/// extra field to exactly `blob_size` bytes.
fn synthetic_tx(outputs: usize, rounds: usize, blob_size: usize, salt: u8) -> Vec<u8> {
    let rct_base = RctSigBase {
        rct_type: RctType::BulletproofPlus,
        fee: 1_000_000,
        pseudo_outs: Vec::new(),
        ecdh_info: vec![
            EcdhInfo {
                mask: [0; 32],
                amount: [salt; 32],
            };
            outputs
        ],
        out_pk: vec![[salt; 32]; outputs],
        mask_sums: None,
    }
    .to_bytes()
    .expect("rct base");
    let mut prunable = Writer::new();
    prunable.write_varint(1);
    prunable.write_bytes(&[0x11; 6 * 32]);
    for _ in 0..2 {
        prunable.write_varint(rounds as u64);
        prunable.write_bytes(&vec![0x22; rounds * 32]);
    }
    // One CLSAG over a ring of 16 plus its pseudo output.
    prunable.write_bytes(&[0x33; (16 + 2) * 32 + 32]);
    let build = |extra: usize| {
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: 0,
                vin: vec![TxIn::Key {
                    amount: 0,
                    asset_type: b"ZEPH".to_vec(),
                    key_offsets: (1..=16).collect(),
                    k_image: [salt; 32],
                }],
                vout: (0..outputs)
                    .map(|index| TxOut {
                        amount: 0,
                        target: TxOutTarget::TaggedKey {
                            key: [index as u8; 32],
                            asset_type: b"ZEPH".to_vec(),
                            view_tag: 0,
                        },
                    })
                    .collect(),
                extra: vec![salt; extra],
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: rct_base.clone(),
            rct_prunable: prunable.as_slice().to_vec(),
        }
        .to_bytes()
    };
    let unpadded = build(0).len();
    assert!(
        unpadded < blob_size,
        "{unpadded} bytes do not fit {blob_size}"
    );
    // The extra length varint grows with the padding; settle the size.
    let mut extra = blob_size - unpadded;
    loop {
        let blob = build(extra);
        match blob.len() {
            len if len == blob_size => break blob,
            len if len > blob_size => extra -= len - blob_size,
            len => extra += blob_size - len,
        }
    }
}

#[test]
fn a_block_shaped_like_62239_is_weighed_like_cpp() {
    let config = Network::Mainnet.config();
    let miner_tx =
        Transaction::from_bytes(&decode_hex(config.genesis_tx).expect("hex")).expect("miner tx");
    let miner_size = miner_tx.to_bytes().len();

    // Six transactions: two 16 output Bulletproof+ transactions (clawback
    // 3430 each) and four plain two output transactions. Their blob sizes
    // put the bare block size just inside the full reward zone.
    let clawback = 2 * BPP_16_OUTPUT_CLAWBACK;
    let blob_total = BLOCK_62239_WEIGHT - clawback;
    assert_eq!(blob_total, 296_864);
    let mut sizes = [60_000_usize, 60_000, 40_000, 40_000, 40_000, 0];
    sizes[5] = blob_total as usize - miner_size - sizes.iter().sum::<usize>();
    let blobs: Vec<Vec<u8>> = sizes
        .iter()
        .enumerate()
        .map(|(index, &size)| {
            let (outputs, rounds) = if index < 2 { (16, 10) } else { (2, 7) };
            synthetic_tx(outputs, rounds, size, index as u8 + 1)
        })
        .collect();
    let block = Block {
        header: BlockHeader {
            major_version: 2,
            minor_version: 2,
            timestamp: 1_700_000_000,
            prev_id: [0x62; 32],
            nonce: 62_239,
            pricing_record: vec![0; zephyr_primitives::pricing_record_size(2)],
        },
        miner_tx,
        tx_hashes: blobs
            .iter()
            .map(|blob| Transaction::from_bytes(blob).expect("tx").hash())
            .collect(),
    };

    let bare: u64 = miner_size as u64 + blobs.iter().map(|blob| blob.len() as u64).sum::<u64>();
    assert_eq!(bare, 296_864);
    let weight = block_weight(&block, &blobs).expect("weight");
    assert_eq!(weight, BLOCK_62239_WEIGHT);
    for (index, blob) in blobs.iter().enumerate() {
        let tx = Transaction::from_bytes(blob).expect("tx");
        let expected = blob.len() as u64 + if index < 2 { BPP_16_OUTPUT_CLAWBACK } else { 0 };
        assert_eq!(tx.weight(blob.len()), Ok(expected));
    }

    // The bare size pays the full reward, the C++ weight pays the penalty.
    let generated = generated_for_base(BLOCK_62239_BASE_REWARD);
    let median = block_weight_limits(&[20_000; 100], None).median;
    let bare_reward = block_reward(median, bare, generated).expect("reward");
    assert_eq!(governance_reward(bare_reward), UNPENALIZED_GOVERNANCE);
    let reward = block_reward(median, weight, generated).expect("reward");
    assert_eq!(governance_reward(reward), BLOCK_62239_GOVERNANCE);
}

#[test]
fn captured_devnet_block_weights_match_the_reference_node() {
    let vectors = vectors();
    let window = vectors.ma_window().expect("devnet_ma_window.json");
    let headers: std::collections::HashMap<u64, _> = window
        .headers
        .iter()
        .map(|header| (header.height, header))
        .collect();
    let transactions: std::collections::HashMap<String, Vec<u8>> = vectors
        .transactions()
        .expect("devnet_txs.json")
        .transactions
        .into_iter()
        .map(|tx| (tx.tx_hash, from_hex(&tx.as_hex).expect("tx hex")))
        .collect();

    let mut checked = 0;
    for vector in vectors.blocks().expect("devnet_blocks.json").blocks {
        let Some(header) = headers.get(&vector.height) else {
            continue;
        };
        let block = Block::from_bytes(&from_hex(&vector.blob).expect("hex")).expect("block");
        let Some(blobs) = block
            .tx_hashes
            .iter()
            .map(|hash| transactions.get(&to_hex(hash)).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        assert_eq!(
            block_weight(&block, &blobs).expect("weight"),
            header.block_weight,
            "block weight at height {}",
            vector.height
        );
        checked += 1;
    }
    assert!(checked >= 40, "only {checked} blocks checked");

    // Every captured header is past the long term window, where the long
    // term weight is clamped to `[effective * 10 / 17, effective * 1.7]`.
    // The long term weights of the window are all 176470, so that is also
    // their median, and the effective median is the full reward zone.
    for header in &window.headers {
        assert!(header.height >= LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE);
        assert_eq!(
            next_long_term_block_weight(header.block_weight, Some(176_470)),
            header.long_term_weight,
            "long term weight at height {}",
            header.height
        );
    }
}

#[test]
fn penalized_block_reward_is_identical_across_hard_forks() {
    // Values computed independently from the C++ formula for
    // `already_generated_coins = 1534228752227141713` (base reward
    // 16129031487924).
    let generated = 1_534_228_752_227_141_713;
    let cases: [(u64, u64, Option<u64>); 9] = [
        (300_000, 300_000, Some(16_129_031_487_924)),
        (300_000, 300_001, Some(16_129_031_487_744)),
        (300_000, 303_724, Some(16_126_546_151_841)),
        (300_000, 450_000, Some(12_096_773_615_943)),
        (300_000, 599_999, Some(107_526_697)),
        (300_000, 600_000, Some(0)),
        (300_000, 600_001, None),
        (1_000_000, 1_500_000, Some(12_096_773_615_943)),
        // A median below the full reward zone is raised to it first.
        (250_000, 303_724, Some(16_126_546_151_841)),
    ];
    for version in 1..=11_u8 {
        // `get_min_block_weight(version)` is the V5 zone for every version.
        assert_eq!(full_reward_zone(version), FULL_REWARD_ZONE);
        for (median_weight, weight, expected) in cases {
            assert_eq!(
                block_reward(median_weight, weight, generated),
                expected,
                "HF{version}: median {median_weight}, weight {weight}"
            );
        }
    }
    // The genesis block is never penalized.
    assert_eq!(
        block_reward(300_000, 599_999, 0),
        Some(500_000_000_000_000_000)
    );
    // The tail emission floor is penalized like any other base reward.
    assert_eq!(
        block_reward(300_000, 450_000, MONEY_SUPPLY - 1),
        Some(600_000_000_000 * 3 / 4)
    );
}

#[test]
fn cumulative_weight_limits_follow_update_next_cumulative_weight_limit() {
    // Short chain branch: the plain short term median, raised to the zone.
    assert_eq!(block_weight_limits(&[], None).median, 300_000);
    assert_eq!(
        block_weight_limits(&[400_000, 500_000], None).median,
        450_000
    );
    assert_eq!(
        block_weight_limits(&[400_000, 500_000], None).limit,
        900_000
    );

    // Long term branch: the long term effective median is never below the
    // zone, bounds the short term median from below, and caps it at the
    // surge factor.
    let limits = block_weight_limits(&[1_000; 100], Some(176_470));
    assert_eq!(limits.median, 300_000);
    let limits = block_weight_limits(&[400_000; 100], Some(100_000));
    assert_eq!(limits.median, 400_000);
    let limits = block_weight_limits(&[50_000; 100], Some(1_000_000));
    assert_eq!(limits.median, 1_000_000);
    assert_eq!(limits.limit, 2_000_000);
    let limits = block_weight_limits(&[20_000_000; 100], Some(300_000));
    assert_eq!(
        limits.median,
        SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR * 300_000
    );

    // `get_next_long_term_block_weight`.
    assert_eq!(next_long_term_block_weight(1_000, None), 1_000);
    assert_eq!(next_long_term_block_weight(700_000, None), 700_000);
    assert_eq!(next_long_term_block_weight(1_000, Some(0)), 176_470);
    assert_eq!(next_long_term_block_weight(400_000, Some(300_000)), 400_000);
    assert_eq!(next_long_term_block_weight(600_000, Some(300_000)), 510_000);
    assert_eq!(next_long_term_block_weight(1_000, Some(1_000_000)), 588_235);
    assert_eq!(
        next_long_term_block_weight(5_000_000, Some(1_000_000)),
        1_700_000
    );
}

#[test]
fn rolling_median_matches_the_epee_median() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % 1_000
    };
    for capacity in [1_usize, 2, 3, 10, 101] {
        let mut rolling = RollingMedian::new(capacity);
        let mut values = Vec::new();
        for _ in 0..500 {
            let value = next();
            rolling.insert(value);
            values.push(value);
            let start = values.len().saturating_sub(capacity);
            assert_eq!(rolling.median(), median(&values[start..]));
            assert_eq!(rolling.len(), values.len() - start);
        }
    }
    // A bulk built window behaves like one filled value by value.
    let values: Vec<u64> = (0..300).map(|_| next()).collect();
    let mut bulk = RollingMedian::from_values(101, values.iter().copied());
    let mut filled = RollingMedian::new(101);
    for &value in &values {
        filled.insert(value);
    }
    assert_eq!(bulk.median(), filled.median());
    assert_eq!(bulk.median(), median(&values[199..]));
    for _ in 0..200 {
        let value = next();
        bulk.insert(value);
        filled.insert(value);
        assert_eq!(bulk.median(), filled.median());
    }
    assert_eq!(bulk, filled);
    assert_eq!(RollingMedian::new(4).median(), 0);
    let mut odd = RollingMedian::new(2);
    odd.insert(u64::MAX);
    odd.insert(u64::MAX - 2);
    assert_eq!(odd.median(), u64::MAX - 1);
}

/// Commit `weights.len()` blocks with the given block and long term weights.
fn commit_chain(store: &NodeStore, start: u64, weights: &[(u64, u64)], salt: u8) {
    for (offset, &(weight, long_term)) in weights.iter().enumerate() {
        let height = start + offset as u64;
        let mut hash = [salt; 32];
        hash[..8].copy_from_slice(&height.to_le_bytes());
        let mut record = BlockRecord::new(height, hash);
        record.block_weight = weight;
        record.long_term_weight = Some(long_term);
        record.timestamp = height;
        store.commit_block(&record).expect("commit");
    }
}

#[test]
fn the_long_term_median_cache_tracks_the_chain() {
    let store = NodeStore::in_memory().expect("store");
    let weights: Vec<(u64, u64)> = (0..300_u64)
        .map(|height| (1_000 + height, (height * 7_919) % 1_009))
        .collect();
    commit_chain(&store, 0, &weights, 0xa0);
    let naive = |start: u64, count: usize| {
        let long_term: Vec<u64> = weights[start as usize..start as usize + count]
            .iter()
            .map(|&(_, long_term)| long_term)
            .collect();
        median(&long_term)
    };
    assert_eq!(store.long_term_weight(5).unwrap(), Some(weights[5].1));
    assert_eq!(
        store.long_term_weights(10, 3).unwrap(),
        vec![weights[10].1, weights[11].1, weights[12].1]
    );
    // A fresh window, the same window again, then a window sliding up one
    // block at a time (the incremental path).
    for start in 0..150 {
        assert_eq!(
            store.long_term_weight_median(start, 100).unwrap(),
            naive(start, 100)
        );
        assert_eq!(
            store.long_term_weight_median(start, 100).unwrap(),
            naive(start, 100)
        );
    }
    // A different window size and a jump rebuild the window.
    assert_eq!(
        store.long_term_weight_median(17, 33).unwrap(),
        naive(17, 33)
    );
    assert_eq!(
        store.long_term_weight_median(190, 100).unwrap(),
        naive(190, 100)
    );
    assert!(store.long_term_weight_median(0, 0).is_err());

    // A reorganisation replaces the top blocks: the cached window (keyed
    // by the hash of its last block) must not survive it.
    assert_eq!(
        store.long_term_weight_median(200, 100).unwrap(),
        naive(200, 100)
    );
    store.pop_blocks(249).expect("pop");
    assert_eq!(store.long_term_weight(250).unwrap(), None);
    let replacement: Vec<(u64, u64)> = (250..300_u64)
        .map(|height| (height, 5_000 + height))
        .collect();
    commit_chain(&store, 250, &replacement, 0xb0);
    let mut expected: Vec<u64> = weights[200..250]
        .iter()
        .map(|&(_, long_term)| long_term)
        .collect();
    expected.extend(replacement.iter().map(|&(_, long_term)| long_term));
    assert_eq!(
        store.long_term_weight_median(200, 100).unwrap(),
        median(&expected)
    );

    // A record without a long term weight stores its block weight.
    let mut record = BlockRecord::new(300, [0xc0; 32]);
    record.block_weight = 4_242;
    store.commit_block(&record).expect("commit");
    assert_eq!(store.long_term_weight(300).unwrap(), Some(4_242));
    assert_eq!(
        store.block_record(300).unwrap().unwrap().long_term_weight,
        Some(4_242)
    );
}

#[test]
fn store_weight_limits_use_the_short_term_window_below_the_long_term_window() {
    let store = NodeStore::in_memory().expect("store");
    assert_eq!(
        block_weight_limits_for_store(&store).unwrap(),
        block_weight_limits(&[], None)
    );
    // 150 blocks, the last 100 of which are heavy: the median follows the
    // last 100 block weights only.
    let weights: Vec<(u64, u64)> = (0..150_u64)
        .map(|height| {
            let weight = if height < 50 { 1_000 } else { 400_000 + height };
            (weight, weight)
        })
        .collect();
    commit_chain(&store, 0, &weights, 0xd0);
    let limits = block_weight_limits_for_store(&store).unwrap();
    let last: Vec<u64> = weights[50..].iter().map(|&(weight, _)| weight).collect();
    assert_eq!(limits.median, median(&last));
    assert_eq!(limits.long_term_median, None);
    assert_eq!(limits.next_long_term_block_weight(123_456), 123_456);
}

#[test]
fn store_weight_limits_apply_the_long_term_median_from_the_window_size_on() {
    // A store whose chain height is past the long term window. It starts
    // mid-chain (like the differential harness), so the window holds only
    // the stored heights.
    let store = NodeStore::in_memory().expect("store");
    let start = LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE;
    let weights: Vec<(u64, u64)> = (0..120_u64)
        .map(|offset| (2_000_000 + offset, 400_000 + offset * 10))
        .collect();
    commit_chain(&store, start, &weights, 0xe0);
    let limits = block_weight_limits_for_store(&store).unwrap();
    let long_term: Vec<u64> = weights.iter().map(|&(_, long_term)| long_term).collect();
    let short_term: Vec<u64> = weights[20..].iter().map(|&(weight, _)| weight).collect();
    assert_eq!(limits.long_term_median, Some(median(&long_term)));
    // The heavy short term median is capped by nothing here (it is below the
    // surge cap) and bounded below by the long term effective median.
    assert_eq!(
        limits,
        block_weight_limits(&short_term, Some(median(&long_term)))
    );
    assert_eq!(limits.median, median(&short_term));
    // The next long term weight is clamped to 1.7 times the long term median.
    let effective = median(&long_term);
    assert_eq!(
        limits.next_long_term_block_weight(u64::from(u32::MAX)),
        effective + effective * 7 / 10
    );
    assert_eq!(limits.next_long_term_block_weight(1), effective * 10 / 17);
}
