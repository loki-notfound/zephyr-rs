//! Prompt 09: full `validate_miner_transaction` coinbase reward validation.
//!
//! * Every one of the 53 captured C++ blocks in `vectors/devnet_blocks.json`
//!   passes the full reward rules with its real fee map. The base reward of
//!   each block is reconstructed from the C++ chain itself: the 900 captured
//!   headers pin `already_generated_coins` to a narrow interval, and every
//!   block's `get_block_reward` result is the same at both ends of it.
//! * The HF11 fork block 536000 of the same C++ chain exercises the
//!   unauditable payout rule and the deterministic governance keypair. Its
//!   payout key is derived from the capture node's own `GOV_WALLET_ADDRESS_2`,
//!   which is not the reference constant (see the test), so the output key
//!   itself is checked against the reference address derivation instead.
//! * Inflation, layout, and fee output attacks are rejected, and the C++
//!   wrapping `uint64_t` reward sum (`ZEPH-CSB-005`) is reproduced.
//! * `ValidatorConfig::for_network` enforces the rules inside
//!   `validate_block` and fails closed without a base reward; replay keeps
//!   them off.

use std::collections::{BTreeMap, HashMap};

use zephyr_diff_oracle::{HeaderVector, Vectors};
use zephyr_djed::{reserve_reward, zeph_yield_reward};
use zephyr_node::validator::{GENESIS_BLOCK_REWARD, UNAUDITABLE_ZEPH_AMOUNT};
use zephyr_node::{
    add_fee, block_reward, governance_reward_key_matches, transaction_fee, validate_miner_reward,
    BlockValidator, ChainLink, FeeMap, ValidationContext, ValidationError, ValidatorConfig,
};
use zephyr_primitives::{
    decode_hex, pricing_record_size, Asset, Block, BlockHeader, Network, Transaction,
    TransactionPrefix, TxIn, TxOut, TxOutTarget,
};

const HF: u8 = 11;

/// `get_block_reward` for a block below the full reward zone.
fn base(generated: u64) -> u64 {
    block_reward(0, 1, generated).expect("reward")
}

/// The native miner output of an HF11 block: base minus reserve and yield.
fn net(base: u64) -> u64 {
    base - reserve_reward(base, HF) - zeph_yield_reward(base)
}

/// Every base reward whose HF11 miner share is `reward`.
fn bases_for(reward: u64) -> Vec<u64> {
    let estimate = (u128::from(reward) * 20 / 13) as u64;
    (estimate.saturating_sub(64)..=estimate + 64)
        .filter(|candidate| net(*candidate) == reward)
        .collect()
}

/// The `already_generated_coins` values whose base reward is `base`:
/// `(MONEY_SUPPLY - generated) >> 20 == base`.
fn generated_range(base: u64) -> (u64, u64) {
    let low = u64::MAX - ((base << 20) | ((1 << 20) - 1));
    let high = u64::MAX - (base << 20);
    (low, high)
}

/// Largest `x` with `x + base(x) <= target`; `x + base(x)` never decreases.
fn generated_before(target: u64, round_up: bool) -> u64 {
    let (mut low, mut high) = (0_u64, target);
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if middle + base(middle) <= target {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    if round_up && low + base(low) < target {
        low + 1
    } else {
        low
    }
}

/// `already_generated_coins` interval before each height from `start` to
/// `end`, pinned by the coinbase only headers of the captured window.
fn generated_intervals(
    headers: &[HeaderVector],
    start: u64,
    end: u64,
) -> BTreeMap<u64, (u64, u64)> {
    let by_height: HashMap<u64, &HeaderVector> = headers
        .iter()
        .map(|header| (header.height, header))
        .collect();
    let first = headers.iter().map(|header| header.height).min().unwrap();
    let last = headers.iter().map(|header| header.height).max().unwrap();
    let (mut low, mut high) = (0_u64, u64::MAX);
    let mut forward = BTreeMap::new();
    for height in first..=end.max(last) {
        if let Some(header) = by_height.get(&height).filter(|header| header.num_txes == 0) {
            let candidates = bases_for(header.reward);
            assert!(!candidates.is_empty(), "no base reward for header {height}");
            let (a, _) = generated_range(*candidates.iter().max().unwrap());
            let (_, b) = generated_range(*candidates.iter().min().unwrap());
            low = low.max(a);
            high = high.min(b);
            assert!(low <= high, "captured rewards are inconsistent at {height}");
        }
        forward.insert(height, (low, high));
        low += base(low);
        high += base(high);
    }
    // The interval is only narrow after the last header; walk back from it
    // to the earliest captured block.
    let (mut low, mut high) = forward[&last];
    for height in (start..last).rev() {
        low = generated_before(low, true);
        high = generated_before(high, false);
        forward.insert(height, (low, high));
    }
    forward
}

fn fee_map_for(block: &Block, txs: &HashMap<[u8; 32], Transaction>) -> FeeMap {
    let mut fee_map = FeeMap::new();
    for hash in &block.tx_hashes {
        let tx = &txs[hash];
        let source = tx
            .prefix
            .vin
            .iter()
            .find_map(|input| match input {
                TxIn::Key { asset_type, .. } => {
                    Asset::parse_any(core::str::from_utf8(asset_type).ok()?)
                }
                _ => None,
            })
            .expect("source asset");
        add_fee(&mut fee_map, source, HF, transaction_fee(tx).expect("fee"));
    }
    fee_map
}

fn set_amount(tx: &mut Transaction, index: usize, amount: u64) {
    tx.prefix.vout[index].amount = amount;
}

#[test]
fn all_53_captured_blocks_pass_full_coinbase_validation() {
    let vectors = Vectors::locate().expect("vectors");
    let blocks = vectors.blocks().expect("blocks").blocks;
    let window = vectors.ma_window().expect("window");
    let txs: HashMap<[u8; 32], Transaction> = vectors
        .transactions()
        .expect("transactions")
        .transactions
        .iter()
        .map(|vector| {
            let tx = Transaction::from_bytes(&decode_hex(&vector.as_hex).unwrap()).unwrap();
            (tx.hash(), tx)
        })
        .collect();
    assert_eq!(blocks.len(), 53);
    let start = blocks.iter().map(|block| block.height).min().unwrap();
    let end = blocks.iter().map(|block| block.height).max().unwrap();
    let intervals = generated_intervals(&window.headers, start, end);

    let mut with_fees = 0;
    for vector in &blocks {
        let block = Block::from_bytes(&decode_hex(&vector.blob).unwrap()).unwrap();
        assert_eq!(zephyr_node::to_hex(&block.id()), vector.hash);
        let (low, high) = intervals[&vector.height];
        let base_reward = base(low);
        assert_eq!(
            base_reward,
            base(high),
            "base reward at {} is not pinned",
            vector.height
        );
        let fee_map = fee_map_for(&block, &txs);
        if !fee_map.is_empty() {
            with_fees += 1;
        }
        validate_miner_reward(
            &block.miner_tx,
            vector.height,
            HF,
            base_reward,
            &fee_map,
            Network::Mainnet,
        )
        .unwrap_or_else(|error| panic!("block {}: {error}", vector.height));

        // One atomic unit more than the C++ reward is inflation.
        let mut inflated = block.miner_tx.clone();
        let amount = inflated.prefix.vout[0].amount;
        set_amount(&mut inflated, 0, amount + 1);
        assert!(matches!(
            validate_miner_reward(
                &inflated,
                vector.height,
                HF,
                base_reward,
                &fee_map,
                Network::Mainnet
            ),
            Err(ValidationError::MinerReward(_))
        ));
        // So is the next base reward up.
        assert!(validate_miner_reward(
            &block.miner_tx,
            vector.height,
            HF,
            base_reward + 100,
            &fee_map,
            Network::Mainnet
        )
        .is_err());
    }
    assert_eq!(
        with_fees, 50,
        "every captured transaction pays its fee to the miner"
    );
}

/// Block 536000 of the captured C++ chain (mainnet network type): the HF11
/// fork block, with its one transaction's 0.0067417 ZPH fee.
const FORK_BLOCK: &str = "0b0bd583c0d806152f3c02cb39de6a0e23cc20082dbdd63a4e9c2c9329dda9db732b9a72e4cf070000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003fcdb2001ffc0db200296949fecb2c201029d4175d916141e311bd586f838ccdd90b956b47e44a2a80b596a56caea25d656035a50488780c08485e6cfc4d51a02f08175c1d2ebff065dc3aa0bb80021bf54ec1bf69bb1eadd88b0a9fd78da8a85035a50483b45012c2fe79f2d0d7e9968678f8e445ef66408816c25c9cf9d9650dcfe8765ebc3e702010001df65d53880aa6e9fc51cf5b04d74dd33cfb13851493a135bd7e920653ad6153d00000000010854c1673b370b79ee43b667a3cc28a21ff6d801f5b03824822c7938afe6d5cd";
const FORK_BLOCK_ID: &str = "cdbfefc522297fb40192b29b45e72f3125c9be967b0538becf7f09f43e248465";
const FORK_BLOCK_FEE: u64 = 6_741_700_000;

fn output_key(tx: &Transaction, index: usize) -> [u8; 32] {
    match &tx.prefix.vout[index].target {
        TxOutTarget::TaggedKey { key, .. } => *key,
        _ => panic!("tagged key"),
    }
}

/// The reference `get_deterministic_output_key` for a governance wallet.
fn governance_key(height: u64, address: &str, index: u64) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&height.to_le_bytes());
    let secret = zephyr_crypto::SecretKey::from_bytes(bytes).unwrap();
    let address = zephyr_crypto::Address::decode(address).unwrap();
    let derivation = zephyr_crypto::key_derivation(&address.view, &secret).unwrap();
    zephyr_crypto::derive_public_key(&derivation, index, &address.spend)
        .unwrap()
        .0
}

#[test]
fn hf11_fork_block_matches_the_cpp_unauditable_payout() {
    let captured = Block::from_bytes(&decode_hex(FORK_BLOCK).unwrap()).unwrap();
    assert_eq!(zephyr_node::to_hex(&captured.id()), FORK_BLOCK_ID);
    let height = 536_000;
    assert_eq!(captured.miner_tx.prefix.vout.len(), 2);
    assert_eq!(
        captured.miner_tx.prefix.vout[1].amount,
        UNAUDITABLE_ZEPH_AMOUNT
    );

    // `add_tx_pub_key_to_extra(tx, gov_key.pub)`: the last extra field is
    // the public key of `get_deterministic_keypair_from_height(536000)`.
    let extra = &captured.miner_tx.prefix.extra;
    let height_secret = {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&536_000_u64.to_le_bytes());
        zephyr_crypto::SecretKey::from_bytes(bytes).unwrap()
    };
    assert_eq!(
        extra[extra.len() - 32..],
        zephyr_crypto::public_key_from_secret(&height_secret).0
    );

    // The capture node pays the unauditable amount to its own second
    // governance wallet: the key matches neither reference governance
    // address, so a node built from the reference constants rejects it.
    let governance_2 = Network::Mainnet.config().governance_wallet_2;
    let captured_key = output_key(&captured.miner_tx, 1);
    for address in [governance_2, Network::Mainnet.config().governance_wallet] {
        assert!(!governance_reward_key_matches(
            height,
            address,
            1,
            &captured_key
        ));
    }

    // Re-keyed to the reference wallet, every C++ amount and layout rule of
    // the captured block holds.
    let mut tx = captured.miner_tx.clone();
    let reference_key = governance_key(height, governance_2, 1);
    if let TxOutTarget::TaggedKey { key, .. } = &mut tx.prefix.vout[1].target {
        *key = reference_key;
    }
    assert!(governance_reward_key_matches(
        height,
        governance_2,
        1,
        &reference_key
    ));
    assert!(!governance_reward_key_matches(
        height + 1,
        governance_2,
        1,
        &reference_key
    ));
    assert!(!governance_reward_key_matches(
        height,
        governance_2,
        0,
        &reference_key
    ));
    let tx = &tx;

    let mut fee_map = FeeMap::new();
    add_fee(&mut fee_map, Asset::Zph, HF, FORK_BLOCK_FEE);
    let candidates = bases_for(tx.prefix.vout[0].amount - FORK_BLOCK_FEE);
    assert!(!candidates.is_empty());
    let base_reward = candidates[0];
    validate_miner_reward(tx, height, HF, base_reward, &fee_map, Network::Mainnet)
        .expect("C++ fork block");

    let reject = |tx: &Transaction| {
        validate_miner_reward(tx, height, HF, base_reward, &fee_map, Network::Mainnet).unwrap_err()
    };
    assert!(reject(&captured.miner_tx)
        .to_string()
        .contains("governance reward public key"));
    // A forged governance key.
    let mut forged = tx.clone();
    if let TxOutTarget::TaggedKey { key, .. } = &mut forged.prefix.vout[1].target {
        key[0] ^= 1;
    }
    assert!(reject(&forged)
        .to_string()
        .contains("governance reward public key"));
    // A larger unauditable payout.
    let mut forged = tx.clone();
    set_amount(&mut forged, 1, UNAUDITABLE_ZEPH_AMOUNT + 1);
    assert!(reject(&forged).to_string().contains("unauditable"));
    // Dropping the payout breaks the fork block layout.
    let mut forged = tx.clone();
    forged.prefix.vout.truncate(1);
    assert!(reject(&forged).to_string().contains("outputs"));
    // One block later the same layout is one output too many.
    assert!(
        validate_miner_reward(tx, height + 1, HF, base_reward, &fee_map, Network::Mainnet).is_err()
    );
}

fn output(amount: u64, asset: &[u8], key: [u8; 32]) -> TxOut {
    TxOut {
        amount,
        target: TxOutTarget::TaggedKey {
            key,
            asset_type: asset.to_vec(),
            view_tag: 0,
        },
    }
}

fn coinbase(height: u64, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: height + 60,
            vin: vec![TxIn::Gen { height }],
            vout: outputs,
            extra: Vec::new(),
            pricing_record_height: 0,
            amount_burnt: 0,
            amount_minted: 0,
        },
        signatures: Vec::new(),
        rct_base: vec![0],
        rct_prunable: Vec::new(),
    }
}

const HEIGHT: u64 = 600_000;
const BASE: u64 = 7_000_000_000_000;

#[test]
fn coinbase_inflation_and_layout_attacks_are_rejected() {
    let check = |tx: &Transaction, fee_map: &FeeMap| {
        validate_miner_reward(tx, HEIGHT, HF, BASE, fee_map, Network::Mainnet)
    };
    let miner = net(BASE);
    let empty = FeeMap::new();
    assert!(check(
        &coinbase(HEIGHT, vec![output(miner, b"ZPH", [1; 32])]),
        &empty
    )
    .is_ok());
    // Inflating the miner output, or keeping the reserve and yield shares.
    for amount in [miner + 1, BASE, miner - 1] {
        assert!(check(
            &coinbase(HEIGHT, vec![output(amount, b"ZPH", [1; 32])]),
            &empty
        )
        .is_err());
    }
    // Splitting the reward into two native outputs breaks the layout.
    let split = coinbase(
        HEIGHT,
        vec![
            output(miner - 5, b"ZPH", [1; 32]),
            output(5, b"ZPH", [2; 32]),
        ],
    );
    assert!(check(&split, &empty)
        .unwrap_err()
        .to_string()
        .contains("outputs"));
    // The legacy native name is refused from the audit fork on.
    assert!(check(
        &coinbase(HEIGHT, vec![output(miner, b"ZEPH", [1; 32])]),
        &empty
    )
    .unwrap_err()
    .to_string()
    .contains("must be ZPH"));

    // Fees: native fees join the miner output, other assets get one output
    // each paying exactly their fee.
    let mut fee_map = FeeMap::new();
    add_fee(&mut fee_map, Asset::Zph, HF, 30);
    add_fee(&mut fee_map, Asset::Zsd, HF, 20);
    let paid = |native: u64, zsd: u64| {
        coinbase(
            HEIGHT,
            vec![
                output(native, b"ZPH", [1; 32]),
                output(zsd, b"ZSD", [2; 32]),
            ],
        )
    };
    assert!(check(&paid(miner + 30, 20), &fee_map).is_ok());
    assert!(check(&paid(miner + 31, 20), &fee_map).is_err());
    assert!(check(&paid(miner + 30, 21), &fee_map).is_err());
    assert!(check(&paid(miner + 30, 19), &fee_map).is_err());
    // An asset that paid no fee cannot be minted by the miner.
    let mut minted = paid(miner + 30, 20);
    minted.prefix.vout[1] = output(20, b"ZRS", [2; 32]);
    assert!(check(&minted, &fee_map).is_err());
    // Without the ZSD fee the ZSD output is one output too many.
    let mut native_only = FeeMap::new();
    add_fee(&mut native_only, Asset::Zph, HF, 30);
    assert!(check(&paid(miner + 30, 20), &native_only).is_err());
    // A native asset may not hide in a fee output slot.
    let mut hidden = paid(miner + 30, 20);
    hidden.prefix.vout[1] = output(20, b"ZPH", [2; 32]);
    assert!(check(&hidden, &fee_map).is_err());
}

/// Before HF6 the second output is the governance reward, keyed to the
/// governance wallet; from HF6 to HF7 the single output is `ZEPH`.
#[test]
fn legacy_hard_fork_layouts_are_enforced() {
    let height: u64 = 200_000;
    let hf = 3;
    let governance = zephyr_djed::governance_reward(BASE);
    let miner = BASE - reserve_reward(BASE, hf);
    // The governance key `construct_miner_tx` derives for this height.
    let gov_key = governance_key(height, Network::Mainnet.config().governance_wallet, 1);
    let tx = |miner_amount: u64, gov_amount: u64, key: [u8; 32]| {
        coinbase(
            height,
            vec![
                output(miner_amount, b"ZEPH", [1; 32]),
                output(gov_amount, b"ZEPH", key),
            ],
        )
    };
    let empty = FeeMap::new();
    let check =
        |tx: &Transaction| validate_miner_reward(tx, height, hf, BASE, &empty, Network::Mainnet);
    // C++ compares the sum of both ZEPH outputs to base minus reserve.
    assert!(check(&tx(miner - governance, governance, gov_key)).is_ok());
    assert!(check(&tx(miner - governance + 1, governance, gov_key)).is_err());
    assert!(check(&tx(miner - governance - 1, governance + 1, gov_key)).is_err());
    assert!(check(&tx(miner - governance, governance, [3; 32]))
        .unwrap_err()
        .to_string()
        .contains("governance reward public key"));

    // HF7: one ZEPH output of base minus reserve (30%) and yield (5%).
    let hf7 = 7;
    let miner = BASE - reserve_reward(BASE, hf7) - zeph_yield_reward(BASE);
    let single = coinbase(450_000, vec![output(miner, b"ZEPH", [1; 32])]);
    assert!(validate_miner_reward(&single, 450_000, hf7, BASE, &empty, Network::Mainnet).is_ok());
    let renamed = coinbase(450_000, vec![output(miner, b"ZPH", [1; 32])]);
    assert!(validate_miner_reward(&renamed, 450_000, hf7, BASE, &empty, Network::Mainnet).is_err());
}

/// `ZEPH-CSB-005`: C++ forms `base - reserve - yield + fee` in `uint64_t`,
/// so a fee total that wraps wraps the expected reward too. The port keeps
/// the wrap instead of rejecting or saturating (no HF12 change).
#[test]
fn zeph_csb_005_reward_sum_wraps_like_cpp() {
    let mut fee_map = FeeMap::new();
    add_fee(&mut fee_map, Asset::Zph, HF, u64::MAX - 9);
    add_fee(&mut fee_map, Asset::Zph, HF, 5);
    assert_eq!(fee_map["ZPH"], u64::MAX - 4);
    let wrapped = net(BASE).wrapping_add(u64::MAX - 4);
    assert_eq!(wrapped, net(BASE) - 5);
    let tx = coinbase(HEIGHT, vec![output(wrapped, b"ZPH", [1; 32])]);
    assert!(validate_miner_reward(&tx, HEIGHT, HF, BASE, &fee_map, Network::Mainnet).is_ok());
}

fn header_block(miner: Transaction) -> Block {
    Block {
        header: BlockHeader {
            major_version: HF,
            minor_version: HF,
            timestamp: 1_700_000_120,
            prev_id: [7; 32],
            nonce: 0,
            pricing_record: vec![0; pricing_record_size(HF)],
        },
        miner_tx: miner,
        tx_hashes: Vec::new(),
    }
}

fn validate(
    config: ValidatorConfig,
    block: &Block,
    base_reward: Option<u64>,
) -> Result<zephyr_node::validator::ValidatedBlock, ValidationError> {
    let validator = BlockValidator::new(ValidatorConfig {
        fixed_difficulty: Some(1),
        hf_override: Some(HF),
        ..config
    });
    #[cfg(feature = "pow-verify")]
    let validator = validator.with_pow(Box::new(zephyr_node::FixedDifficultyVerifier));
    let transactions = HashMap::new();
    let referenced = HashMap::new();
    let context = ValidationContext {
        height: 1,
        parent: Some(ChainLink {
            height: 0,
            hash: [7; 32],
            timestamp: 1_700_000_000,
            cumulative_difficulty: 1,
        }),
        recent_timestamps: &[],
        pricing_history: &[],
        referenced_pricing: &referenced,
        supply: None,
        transactions: &transactions,
        base_reward,
        block_weight: 100,
        now: None,
        ledger: None,
    };
    validator.validate_block(block, &context)
}

#[test]
fn production_policy_enforces_coinbase_amounts_in_validate_block() {
    let base_reward = base(GENESIS_BLOCK_REWARD);
    let honest = header_block(coinbase(1, vec![output(net(base_reward), b"ZPH", [1; 32])]));
    let inflated = header_block(coinbase(
        1,
        vec![output(net(base_reward) + 1, b"ZPH", [1; 32])],
    ));
    let production = ValidatorConfig::for_network(Network::Fakechain);
    assert!(production.require_coinbase_amounts);
    validate(production.clone(), &honest, Some(base_reward)).expect("honest coinbase");
    assert!(matches!(
        validate(production.clone(), &inflated, Some(base_reward)),
        Err(ValidationError::MinerReward(_))
    ));
    // Fail closed: without the base reward the amounts cannot be checked.
    assert_eq!(
        validate(production, &honest, None).unwrap_err(),
        ValidationError::BaseRewardUnavailable(1)
    );
    // Partial window replay does not know the base reward and skips them.
    let replay = ValidatorConfig::replay(Network::Fakechain, "unused");
    assert!(!replay.require_coinbase_amounts);
    assert!(validate(
        ValidatorConfig {
            verify_oracle_signature: false,
            ..replay
        },
        &inflated,
        None
    )
    .is_ok());
}

/// `check_outs_overflow`: output amounts whose plain sum wraps are refused
/// during prevalidation, before any per asset sum is formed.
#[test]
fn coinbase_output_sum_overflow_is_refused() {
    let tx = coinbase(
        1,
        vec![
            output(u64::MAX, b"ZPH", [1; 32]),
            output(2, b"ZSD", [2; 32]),
        ],
    );
    let error = validate(
        ValidatorConfig {
            require_coinbase_amounts: false,
            ..ValidatorConfig::for_network(Network::Fakechain)
        },
        &header_block(tx),
        None,
    )
    .unwrap_err();
    assert_eq!(
        error,
        ValidationError::MinerTransaction("coinbase output amounts overflow")
    );
}
