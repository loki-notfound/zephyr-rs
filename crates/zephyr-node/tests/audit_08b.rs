//! 08b remediation regressions for consensus, Djed, and the node ledger.
//!
//! * `ZEPH-RS-02` / `ZR-02`: a real wallet built RingCT transfer passes the
//!   production validator with ring member resolution and CLSAG
//!   verification; every tampered variant (ring member, commitment, unlock
//!   time, age, asset, balance, version, duplicate hash) and every double
//!   spend (intra transaction, intra block, cross block) is rejected.
//! * `ZEPH-RS-03` / `ZR-03`: a two asset transaction with a zero burnt amount
//!   is rejected, the conversion path checks the referenced rate end to end,
//!   and forged unsigned pricing record fields are rejected on a genesis
//!   synced store, while an unseeded store fails closed.
//! * `ZEPH-RS-25`: `pop_blocks` rolls the ledger back and clears the cached
//!   reserve info; `commit_block` refuses spent key images and duplicate
//!   transactions.

use std::collections::{HashMap, HashSet};

use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::{
    commitment_mask, derivation_to_secret_key, derive_public_key, derive_view_tag, encode_ecdh_v2,
    key_derivation, public_key_from_secret, Address, Hash, SecretKey,
};
use zephyr_djed::{
    pr_reserve_ratio, reserve_coin_price, stable_coin_price, yield_coin_price, CirculatingSupply,
    RESERVE_COIN_PRICE_MIN, YIELD_COIN_PRICE_MIN,
};
use zephyr_node::{
    BlockRecord, BlockValidator, ChainLink, Hash32, LedgerView, NodeError, NodeStore, OutputEntry,
    TxClassification, ValidationContext, ValidationError, ValidatorConfig,
};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::{
    pricing_record_size, Asset, Block, BlockHeader, Network, Transaction, TransactionPrefix, TxIn,
    TxOut, TxOutTarget, COIN,
};
use zephyr_wallet::{
    BalanceTracker, ConversionContext, Destination, FeeParams, OutputSource, RingMember,
    ScannableOutput, ScannableTransaction, TransferRequest, TxBuilder, WalletError, WalletScanner,
    DEFAULT_RING_SIZE,
};

/// Mainnet height inside HF11.
const HEIGHT: u64 = 700_000;
/// Ring member pool size per asset.
const POOL: u64 = 400;
/// Height every pool output was created at.
const MEMBER_HEIGHT: u64 = HEIGHT - 500;
const TIMESTAMP: u64 = 1_800_000_000;

fn secret(seed: u64) -> SecretKey {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[8] = 1;
    SecretKey(bytes)
}

fn ticker(asset: Asset) -> Vec<u8> {
    asset.ticker().as_bytes().to_vec()
}

/// A mock ledger: the RingCT output index, spent key images, and stored
/// transaction hashes.
#[derive(Clone)]
struct MockLedger {
    outputs: HashMap<u64, OutputEntry>,
    spent: HashSet<Hash32>,
    transactions: HashSet<Hash32>,
    complete: bool,
}

impl LedgerView for MockLedger {
    fn key_image_spent(&self, key_image: &Hash32) -> Result<bool, ValidationError> {
        Ok(self.spent.contains(key_image))
    }
    fn transaction_exists(&self, hash: &Hash32) -> Result<bool, ValidationError> {
        Ok(self.transactions.contains(hash))
    }
    fn output(&self, index: u64) -> Result<Option<OutputEntry>, ValidationError> {
        Ok(self.outputs.get(&index).cloned())
    }
    fn complete(&self) -> Result<bool, ValidationError> {
        Ok(self.complete)
    }
}

/// The wallet side mock daemon, backed by the same outputs as the ledger.
struct MockChain {
    outputs: HashMap<Asset, Vec<RingMember>>,
    ledger: MockLedger,
}

impl MockChain {
    fn new() -> Self {
        let mut outputs = HashMap::new();
        let mut ledger = MockLedger {
            outputs: HashMap::new(),
            spent: HashSet::new(),
            transactions: HashSet::new(),
            complete: true,
        };
        let mut next_global = 0;
        for (ordinal, asset) in [Asset::Zph, Asset::Zsd].iter().enumerate() {
            let mut list = Vec::new();
            for index in 0..POOL {
                let member = RingMember {
                    global_index: next_global,
                    key: public_key_from_secret(&secret(10_000 + index * 8 + ordinal as u64)),
                    commitment: CommitmentOpening::new(secret(index + 77), index).commitment(),
                    unlocked: true,
                };
                ledger.outputs.insert(
                    next_global,
                    OutputEntry {
                        key: member.key.0,
                        commitment: member.commitment.0,
                        unlock_time: 0,
                        height: MEMBER_HEIGHT,
                        asset_type: ticker(*asset),
                    },
                );
                next_global += 1;
                list.push(member);
            }
            outputs.insert(*asset, list);
        }
        Self { outputs, ledger }
    }

    /// Fund `wallet` with one output and place it in both the wallet's view
    /// of the chain and the node ledger.
    fn fund(&mut self, wallet: &mut Wallet, asset: Asset, amount: u64, seed: u64) {
        let tx_secret = secret(50_000 + seed);
        let target = wallet.scanner.primary_address();
        let derivation = key_derivation(&target.view, &tx_secret).unwrap();
        let amount_key = derivation_to_secret_key(&derivation, 0);
        let key = derive_public_key(&derivation, 0, &target.spend).unwrap();
        let commitment = CommitmentOpening::new(commitment_mask(&amount_key), amount).commitment();
        let tx = ScannableTransaction {
            hash: Hash([seed as u8; 32]),
            tx_public_key: public_key_from_secret(&tx_secret),
            additional_tx_public_keys: Vec::new(),
            outputs: vec![ScannableOutput {
                asset,
                index: 0,
                key,
                view_tag: derive_view_tag(&derivation, 0),
                amount: 0,
                rct_amount: Some(encode_ecdh_v2(amount, &amount_key)),
                out_pk: Some(commitment),
            }],
            coinbase: false,
            unlock_time: 0,
        };
        let mut output = wallet
            .scanner
            .scan_transaction(&tx, MEMBER_HEIGHT)
            .unwrap()
            .remove(0);
        let list = self.outputs.get_mut(&asset).unwrap();
        let asset_index = (seed * 37 + 101) % (POOL - 50);
        let global = list[asset_index as usize].global_index;
        list[asset_index as usize] = RingMember {
            global_index: global,
            key,
            commitment,
            unlocked: true,
        };
        self.ledger.outputs.insert(
            global,
            OutputEntry {
                key: key.0,
                commitment: commitment.0,
                unlock_time: 0,
                height: MEMBER_HEIGHT,
                asset_type: ticker(asset),
            },
        );
        output.set_output_indices(global, asset_index);
        wallet.tracker.insert(output);
    }
}

impl OutputSource for MockChain {
    fn rct_offsets(&mut self, asset: Asset) -> Result<Vec<u64>, WalletError> {
        let total = self.outputs[&asset].len() as u64;
        let blocks = 200_u64;
        Ok((1..=blocks).map(|block| block * total / blocks).collect())
    }

    fn ring_members(
        &mut self,
        asset: Asset,
        asset_indices: &[u64],
    ) -> Result<Vec<RingMember>, WalletError> {
        let list = &self.outputs[&asset];
        Ok(asset_indices
            .iter()
            .map(|index| list[*index as usize])
            .collect())
    }
}

struct Wallet {
    scanner: WalletScanner,
    tracker: BalanceTracker,
}

impl Wallet {
    fn new(seed: u64) -> Self {
        Self {
            scanner: WalletScanner::new_with_spend_key(
                Network::Mainnet,
                secret(seed),
                secret(seed + 1),
                &[],
            ),
            tracker: BalanceTracker::new(),
        }
    }

    fn address(&self) -> Address {
        self.scanner.primary_address()
    }
}

fn request(
    source: Asset,
    destination: Asset,
    to: Address,
    amount: u64,
    conversion: Option<ConversionContext>,
) -> TransferRequest {
    TransferRequest {
        source_asset: source,
        destination_asset: destination,
        destinations: vec![Destination {
            address: to,
            amount,
        }],
        account: 0,
        subaddr_indices: Vec::new(),
        fee: FeeParams {
            base_fee: 20_000,
            quantization_mask: 10_000,
        },
        unlock_time: 0,
        ring_size: DEFAULT_RING_SIZE,
        blockchain_height: HEIGHT,
        adjusted_time: TIMESTAMP,
        hf_version: 11,
        conversion,
    }
}

/// A funded sender, a recipient, and the shared chain.
struct Fixture {
    chain: MockChain,
    sender: Wallet,
    recipient: Wallet,
}

impl Fixture {
    fn new() -> Self {
        let mut chain = MockChain::new();
        let mut sender = Wallet::new(1);
        chain.fund(&mut sender, Asset::Zph, 50 * COIN, 7);
        Self {
            chain,
            sender,
            recipient: Wallet::new(100),
        }
    }

    fn transfer(&mut self, amount: u64) -> Transaction {
        let builder = TxBuilder::new(&self.sender.scanner, &self.sender.tracker).unwrap();
        let request = request(
            Asset::Zph,
            Asset::Zph,
            self.recipient.address(),
            amount,
            None,
        );
        let built = builder.transfer(&request, &mut self.chain).unwrap();
        built.verify().unwrap();
        built.tx
    }
}

fn miner_tx(height: u64) -> Transaction {
    Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: height + 60,
            vin: vec![TxIn::Gen { height }],
            vout: vec![TxOut {
                amount: 1_000,
                target: TxOutTarget::TaggedKey {
                    key: public_key_from_secret(&secret(90_000 + height)).0,
                    asset_type: b"ZPH".to_vec(),
                    view_tag: 0,
                },
            }],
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

fn parent() -> ChainLink {
    ChainLink {
        height: HEIGHT - 1,
        hash: [0x42; 32],
        timestamp: TIMESTAMP - 120,
        cumulative_difficulty: 1_000,
    }
}

fn block(txs: &[&Transaction], pricing_record: Vec<u8>) -> Block {
    Block {
        header: BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp: TIMESTAMP,
            prev_id: parent().hash,
            nonce: 0,
            pricing_record,
        },
        miner_tx: miner_tx(HEIGHT),
        tx_hashes: txs.iter().map(|tx| tx.hash()).collect(),
    }
}

fn empty_record() -> Vec<u8> {
    vec![0; pricing_record_size(11)]
}

/// The production policy without supply tracking or coinbase amounts (the
/// mock chain has no reserve or emission history, so its coinbase pays a
/// placeholder amount) and with a fixed difficulty. Coinbase amounts are
/// covered by `tests/coinbase.rs`.
fn production() -> BlockValidator {
    let validator = BlockValidator::new(ValidatorConfig {
        fixed_difficulty: Some(1),
        require_supply: false,
        require_coinbase_amounts: false,
        ..ValidatorConfig::for_network(Network::Mainnet)
    });
    #[cfg(feature = "pow-verify")]
    let validator = validator.with_pow(Box::new(zephyr_node::FixedDifficultyVerifier));
    validator
}

struct Inputs {
    transactions: HashMap<Hash32, Transaction>,
    referenced: HashMap<u64, PricingRecord>,
    timestamps: Vec<u64>,
}

impl Inputs {
    fn new(txs: &[&Transaction]) -> Self {
        Self {
            transactions: txs.iter().map(|tx| (tx.hash(), (*tx).clone())).collect(),
            referenced: HashMap::new(),
            timestamps: Vec::new(),
        }
    }
}

fn validate(
    validator: &BlockValidator,
    block: &Block,
    inputs: &Inputs,
    ledger: &dyn LedgerView,
) -> Result<zephyr_node::validator::ValidatedBlock, ValidationError> {
    let context = ValidationContext {
        height: HEIGHT,
        parent: Some(parent()),
        recent_timestamps: &inputs.timestamps,
        pricing_history: &[],
        referenced_pricing: &inputs.referenced,
        supply: None,
        transactions: &inputs.transactions,
        base_reward: None,
        block_weight: 1_000,
        now: Some(TIMESTAMP),
        ledger: Some(ledger),
    };
    validator.validate_block(block, &context)
}

fn reason(result: Result<zephyr_node::validator::ValidatedBlock, ValidationError>) -> String {
    match result {
        Ok(_) => panic!("block must be rejected"),
        Err(error) => error.to_string(),
    }
}

/// `ZEPH-RS-02`: a genuine transfer passes ring resolution, maturity, and
/// CLSAG verification in the production validator.
#[test]
fn zeph_rs_02_valid_ringct_transfer_is_accepted_with_full_verification() {
    let mut fixture = Fixture::new();
    let tx = fixture.transfer(3 * COIN);
    let block = block(&[&tx], empty_record());
    let validated = validate(
        &production(),
        &block,
        &Inputs::new(&[&tx]),
        &fixture.chain.ledger,
    )
    .expect("valid transfer");
    assert_eq!(
        validated.tx_outcomes[0].classification,
        TxClassification::Transfer(Asset::Zph)
    );
}

/// `ZEPH-RS-02`: tampered ring members, commitments, unlock times, ages,
/// and asset types are rejected by the ring resolution and CLSAG checks.
#[test]
fn zeph_rs_02_ring_member_tampering_is_rejected() {
    let mut fixture = Fixture::new();
    let tx = fixture.transfer(3 * COIN);
    let block = block(&[&tx], empty_record());
    let inputs = Inputs::new(&[&tx]);
    let validator = production();
    let TxIn::Key { key_offsets, .. } = &tx.prefix.vin[0] else {
        panic!("key input");
    };
    let members: Vec<u64> = key_offsets
        .iter()
        .scan(0_u64, |absolute, offset| {
            *absolute += offset;
            Some(*absolute)
        })
        .collect();

    let mutate = |change: &dyn Fn(&mut MockLedger)| {
        let mut ledger = fixture.chain.ledger.clone();
        change(&mut ledger);
        reason(validate(&validator, &block, &inputs, &ledger))
    };

    // A decoy commitment that differs from the one the CLSAG signed.
    let error = mutate(&|ledger| {
        let entry = ledger.outputs.get_mut(&members[3]).unwrap();
        entry.commitment = zephyr_crypto::pedersen::zero_commitment(1).0;
    });
    assert!(error.contains("RingCT signatures"), "{error}");
    // A ring member that does not exist.
    let error = mutate(&|ledger| {
        ledger.outputs.remove(&members[5]);
    });
    assert!(error.contains("does not exist"), "{error}");
    // A ring member that is still locked.
    let error = mutate(&|ledger| {
        ledger.outputs.get_mut(&members[0]).unwrap().unlock_time = HEIGHT + 100;
    });
    assert!(error.contains("locked"), "{error}");
    // A ring member younger than the ten block spendable age.
    let error = mutate(&|ledger| {
        ledger.outputs.get_mut(&members[2]).unwrap().height = HEIGHT - 5;
    });
    assert!(error.contains("too young"), "{error}");
    // A ring member of another asset (HF7 onward).
    let error = mutate(&|ledger| {
        ledger.outputs.get_mut(&members[1]).unwrap().asset_type = b"ZSD".to_vec();
    });
    assert!(error.contains("wrong asset type"), "{error}");
    // An incomplete output index cannot resolve rings in production.
    let error = mutate(&|ledger| ledger.complete = false);
    assert_eq!(error, ValidationError::LedgerIncomplete.to_string());
}

/// `ZEPH-RS-02`: cross block, intra block, and intra transaction double
/// spends are rejected, as is a transaction hash already on chain.
#[test]
fn zeph_rs_02_double_spends_and_duplicate_hashes_are_rejected() {
    let mut fixture = Fixture::new();
    let first = fixture.transfer(3 * COIN);
    // The same funded output spent again with another amount.
    let second = fixture.transfer(4 * COIN);
    assert_ne!(first.hash(), second.hash());
    let validator = production();
    let TxIn::Key { k_image, .. } = &first.prefix.vin[0] else {
        panic!("key input");
    };

    // Cross block: the key image is already spent on chain.
    let mut ledger = fixture.chain.ledger.clone();
    ledger.spent.insert(*k_image);
    let single = block(&[&first], empty_record());
    let error = reason(validate(
        &validator,
        &single,
        &Inputs::new(&[&first]),
        &ledger,
    ));
    assert!(error.contains("double spend"), "{error}");

    // Intra block: two transactions spending the same key image.
    let both = block(&[&first, &second], empty_record());
    let error = reason(validate(
        &validator,
        &both,
        &Inputs::new(&[&first, &second]),
        &fixture.chain.ledger,
    ));
    assert!(error.contains("double spend"), "{error}");

    // Intra transaction: the same key image twice in one transaction.
    let mut doubled = first.clone();
    let input = doubled.prefix.vin[0].clone();
    doubled.prefix.vin.push(input);
    let doubled_block = block(&[&doubled], empty_record());
    let error = reason(validate(
        &validator,
        &doubled_block,
        &Inputs::new(&[&doubled]),
        &fixture.chain.ledger,
    ));
    assert!(error.contains("sorted"), "{error}");

    // A transaction hash already stored on chain.
    let mut ledger = fixture.chain.ledger.clone();
    ledger.transactions.insert(first.hash());
    let error = reason(validate(
        &validator,
        &single,
        &Inputs::new(&[&first]),
        &ledger,
    ));
    assert!(error.contains("already in the blockchain"), "{error}");
}

/// `ZEPH-RS-02`: an unbalanced RingCT transaction and a version outside
/// `2..=3` are rejected even though every other field is genuine.
#[test]
fn zeph_rs_02_unbalanced_semantics_and_bad_versions_are_rejected() {
    let mut fixture = Fixture::new();
    let tx = fixture.transfer(3 * COIN);
    let validator = production();

    let mut rct = tx.rct().unwrap();
    rct.base.fee += 1;
    let unbalanced = Transaction::from_rct(tx.prefix.clone(), &rct).unwrap();
    let error = reason(validate(
        &validator,
        &block(&[&unbalanced], empty_record()),
        &Inputs::new(&[&unbalanced]),
        &fixture.chain.ledger,
    ));
    assert!(error.contains("RingCT semantics"), "{error}");

    for version in [0_u64, 1, 4, 200] {
        let mut bad = tx.clone();
        bad.prefix.version = version;
        let error = reason(validate(
            &validator,
            &block(&[&bad], empty_record()),
            &Inputs::new(&[&bad]),
            &fixture.chain.ledger,
        ));
        assert!(error.contains("version"), "version {version}: {error}");
    }
}

fn oracle_record(timestamp: u64) -> PricingRecord {
    PricingRecord {
        spot: 2_500_000_000_000,
        moving_average: 2_400_000_000_000,
        stable: 400_000_000_000,
        stable_ma: 410_000_000_000,
        reserve: 1_300_000_000_000,
        reserve_ma: 1_250_000_000_000,
        reserve_ratio: 5_000_000_000_000,
        reserve_ratio_ma: 5_000_000_000_000,
        yield_price: 1_100_000_000_000,
        timestamp,
        signature: [0; 64],
    }
}

/// `ZEPH-RS-03`: a conversion is checked end to end against the referenced
/// pricing record; a zero burnt amount, a tampered minted amount, and a
/// block without a usable pricing record are rejected.
#[test]
fn zeph_rs_03_conversion_rules_are_enforced_end_to_end() {
    let mut fixture = Fixture::new();
    let reference_height = HEIGHT - 1;
    let reference = oracle_record(TIMESTAMP - 130);
    let builder = TxBuilder::new(&fixture.sender.scanner, &fixture.sender.tracker).unwrap();
    let request = request(
        Asset::Zph,
        Asset::Zsd,
        fixture.recipient.address(),
        2 * COIN,
        Some(ConversionContext {
            pricing_record: reference.clone(),
            pricing_record_height: reference_height,
            supply: None,
            history: Vec::new(),
        }),
    );
    let tx = builder.transfer(&request, &mut fixture.chain).unwrap().tx;
    assert!(tx.prefix.amount_burnt > 0 && tx.prefix.amount_minted > 0);

    // The block carries its own (unsigned in this test) pricing record.
    let validator = {
        let validator = BlockValidator::new(ValidatorConfig {
            fixed_difficulty: Some(1),
            require_supply: false,
            require_coinbase_amounts: false,
            history_complete: false,
            verify_oracle_signature: false,
            ..ValidatorConfig::for_network(Network::Mainnet)
        });
        #[cfg(feature = "pow-verify")]
        let validator = validator.with_pow(Box::new(zephyr_node::FixedDifficultyVerifier));
        validator
    };
    let block_record = oracle_record(TIMESTAMP - 10).to_bytes(11);
    let mut inputs = Inputs::new(&[&tx]);
    inputs
        .referenced
        .insert(reference_height, reference.clone());
    let validated = validate(
        &validator,
        &block(&[&tx], block_record.clone()),
        &inputs,
        &fixture.chain.ledger,
    )
    .expect("valid conversion");
    assert_eq!(
        validated.tx_outcomes[0].classification,
        TxClassification::Conversion(zephyr_djed::TransactionType::MintStable)
    );

    // Production refuses an unresolvable reference.
    let error = reason(validate(
        &validator,
        &block(&[&tx], block_record.clone()),
        &Inputs::new(&[&tx]),
        &fixture.chain.ledger,
    ));
    assert!(error.contains("unavailable pricing record"), "{error}");

    // A block with an empty pricing record cannot carry conversions.
    let error = reason(validate(
        &validator,
        &block(&[&tx], empty_record()),
        &inputs,
        &fixture.chain.ledger,
    ));
    assert!(error.contains("usable pricing record"), "{error}");

    // A tampered minted amount.
    let mut rct = tx.rct().unwrap();
    let mut prefix = tx.prefix.clone();
    prefix.amount_minted += 1;
    let minted = Transaction::from_rct(prefix, &rct).unwrap();
    let mut minted_inputs = Inputs::new(&[&minted]);
    minted_inputs.referenced = inputs.referenced.clone();
    let error = reason(validate(
        &validator,
        &block(&[&minted], block_record.clone()),
        &minted_inputs,
        &fixture.chain.ledger,
    ));
    assert!(error.contains("minted"), "{error}");

    // `amount_burnt == 0, amount_minted > 0` on a two asset transaction: the
    // wire form of such a transaction has no maskSums, and it must be
    // rejected as a conversion with a zero burnt amount.
    let mut prefix = tx.prefix.clone();
    prefix.amount_burnt = 0;
    rct.base.mask_sums = None;
    let zero_burnt = Transaction::from_rct(prefix, &rct).unwrap();
    assert!(!zero_burnt.is_conversion());
    let mut zero_inputs = Inputs::new(&[&zero_burnt]);
    zero_inputs.referenced = inputs.referenced.clone();
    let error = reason(validate(
        &validator,
        &block(&[&zero_burnt], block_record),
        &zero_inputs,
        &fixture.chain.ledger,
    ));
    assert!(error.contains("zero burnt or minted"), "{error}");
}

/// `ZEPH-RS-03`: a transfer may not carry conversion fields, and an audit
/// may not carry a pricing record height.
#[test]
fn zeph_rs_03_transfers_reject_conversion_fields() {
    let mut fixture = Fixture::new();
    let tx = fixture.transfer(3 * COIN);
    let validator = production();
    let rct = tx.rct().unwrap();
    for (burnt, minted, height) in [(5, 0, 0), (0, 5, 0), (0, 0, HEIGHT - 1)] {
        let mut prefix = tx.prefix.clone();
        prefix.amount_burnt = burnt;
        prefix.amount_minted = minted;
        prefix.pricing_record_height = height;
        let bad = Transaction::from_rct(prefix, &rct).unwrap();
        let error = reason(validate(
            &validator,
            &block(&[&bad], empty_record()),
            &Inputs::new(&[&bad]),
            &fixture.chain.ledger,
        ));
        assert!(error.contains("transfer carries"), "{error}");
    }
}

fn genesis_synced_store() -> NodeStore {
    let store = NodeStore::in_memory().unwrap();
    store.set_network(Network::Fakechain).unwrap();
    store.seed_genesis(Network::Fakechain).unwrap();
    store
}

/// `ZEPH-RS-03`: on a store whose supply is tracked from genesis, forged
/// unsigned pricing record fields are rejected; an unseeded store refuses
/// to skip the check.
#[test]
fn zeph_rs_03_forged_derived_fields_are_rejected_on_a_genesis_synced_store() {
    let store = genesis_synced_store();
    let genesis = store.tip().unwrap().unwrap();
    let snapshot = store
        .reserve_snapshot(0)
        .unwrap()
        .expect("genesis snapshot");
    assert_eq!(snapshot.supply, CirculatingSupply::default());
    assert_eq!(
        snapshot.already_generated_coins,
        zephyr_node::validator::GENESIS_BLOCK_REWARD
    );
    assert!(store.ledger_complete().unwrap());

    let validator = {
        let validator = BlockValidator::new(ValidatorConfig {
            fixed_difficulty: Some(1),
            hf_override: Some(11),
            verify_oracle_signature: false,
            ..ValidatorConfig::for_network(Network::Fakechain)
        });
        #[cfg(feature = "pow-verify")]
        let validator = validator.with_pow(Box::new(zephyr_node::FixedDifficultyVerifier));
        validator
    };
    let spot = 2_500_000_000_000;
    let zero = CirculatingSupply::default();
    // Derived values for a zero supply: the plain stable rate, the minimum
    // reserve and yield prices, a zero reserve ratio, and zero moving
    // averages with no history. A non-empty HF11 record must carry a
    // non-zero reserve ratio (`has_essential_rates`), so any record a peer
    // sends for this chain forges at least that field.
    let base = PricingRecord {
        spot,
        moving_average: 0,
        stable: stable_coin_price(&zero, spot),
        stable_ma: 0,
        reserve: RESERVE_COIN_PRICE_MIN,
        reserve_ma: 0,
        reserve_ratio: 5_000_000_000_000,
        reserve_ratio_ma: 0,
        yield_price: YIELD_COIN_PRICE_MIN,
        timestamp: TIMESTAMP - 10,
        signature: [0; 64],
    };
    let check = |record: &PricingRecord, supply: Option<&CirculatingSupply>| {
        let header = BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp: TIMESTAMP,
            prev_id: genesis.1,
            nonce: 0,
            pricing_record: record.to_bytes(11),
        };
        let history = store.pricing_history(900).unwrap();
        let link = ChainLink {
            height: 0,
            hash: genesis.1,
            timestamp: 0,
            cumulative_difficulty: 1,
        };
        validator.validate_header(&header, 1, Some(link), &[], &history, supply, Some(0), None)
    };
    let forged = |change: &dyn Fn(&mut PricingRecord)| {
        let mut record = base.clone();
        change(&mut record);
        check(&record, Some(&snapshot.supply)).unwrap_err()
    };
    assert!(matches!(
        forged(&|record| record.stable += 10_000),
        ValidationError::PricingFieldMismatch {
            field: "stable",
            ..
        }
    ));
    assert!(matches!(
        forged(&|record| record.reserve = 900_000_000_000),
        ValidationError::PricingFieldMismatch {
            field: "reserve",
            ..
        }
    ));
    assert!(matches!(
        forged(&|_| {}),
        ValidationError::PricingFieldMismatch {
            field: "reserve_ratio",
            expected: 0,
            ..
        }
    ));
    assert!(matches!(
        forged(&|record| record.yield_price += 10_000),
        ValidationError::PricingFieldMismatch { .. }
    ));
    // Moving averages must be zero without a full window.
    assert!(matches!(
        forged(&|record| record.stable_ma = 1),
        ValidationError::PricingFieldMismatch {
            field: "stable_ma",
            expected: 0,
            ..
        }
    ));
    // An unseeded store has no supply: production fails closed instead of
    // skipping the derived fields.
    assert_eq!(
        check(&base, None).unwrap_err(),
        ValidationError::SupplyUnavailable(1)
    );

    // With a populated supply the honest record passes and each forged
    // field is caught.
    let supply = CirculatingSupply {
        zeph: 3_000_000 * COIN,
        stables: 1_000_000 * COIN,
        reserves: 400_000 * COIN,
        yield_coins: 10_000 * COIN + 1,
        yield_reserve: 20_000 * COIN + 1,
    };
    let honest = PricingRecord {
        stable: stable_coin_price(&supply, spot),
        reserve: reserve_coin_price(&supply, spot),
        reserve_ratio: pr_reserve_ratio(&supply, spot),
        yield_price: yield_coin_price(&supply),
        ..base.clone()
    };
    check(&honest, Some(&supply)).expect("honest record");
    for change in [
        &(|record: &mut PricingRecord| record.stable += 10_000) as &dyn Fn(&mut PricingRecord),
        &|record| record.reserve += 10_000,
        &|record| record.reserve_ratio += 10_000,
        &|record| record.yield_price += 10_000,
    ] {
        let mut record = honest.clone();
        change(&mut record);
        assert!(matches!(
            check(&record, Some(&supply)),
            Err(ValidationError::PricingFieldMismatch { .. })
        ));
    }
}

/// Transaction blobs keyed by hash, in block order.
type TxBlobs = Vec<(Hash32, Vec<u8>)>;

fn golden_block_with_transactions() -> (Block, Vec<u8>, TxBlobs) {
    let vectors = zephyr_diff_oracle::Vectors::locate().expect("vectors");
    let transactions: HashMap<String, Vec<u8>> = vectors
        .transactions()
        .unwrap()
        .transactions
        .into_iter()
        .map(|tx| (tx.tx_hash, zephyr_node::from_hex(&tx.as_hex).unwrap()))
        .collect();
    let blocks = vectors.blocks().unwrap();
    let vector = blocks
        .blocks
        .iter()
        .find(|block| !block.tx_hashes.is_empty())
        .expect("a block with transactions");
    let blob = zephyr_node::from_hex(&vector.blob).unwrap();
    let block = Block::from_bytes(&blob).unwrap();
    let txs = block
        .tx_hashes
        .iter()
        .map(|hash| (*hash, transactions[&zephyr_node::to_hex(hash)].clone()))
        .collect();
    (block, blob, txs)
}

fn record_for(height: u64, block: &Block, blob: &[u8], txs: &[(Hash32, Vec<u8>)]) -> BlockRecord {
    let mut record = BlockRecord::new(height, block.id());
    record.prev_hash = block.header.prev_id;
    record.header_blob = block.header.to_bytes();
    record.block_blob = Some(blob.to_vec());
    record.major_version = block.header.major_version;
    record.minor_version = block.header.minor_version;
    record.tx_hashes = txs.iter().map(|(hash, _)| *hash).collect();
    record.transactions = txs.to_vec();
    record
}

/// `ZR-02` / `ZEPH-RS-25`: the store indexes outputs and key images, refuses
/// spent key images and duplicate transactions, and `pop_blocks` rolls both
/// back and clears the cached reserve info.
#[test]
fn zr_02_store_ledger_commit_and_rollback() {
    let store = NodeStore::in_memory().unwrap();
    let (block, blob, txs) = golden_block_with_transactions();
    let record = record_for(0, &block, &blob, &txs);
    store.commit_block(&record).unwrap();
    assert!(store.ledger_complete().unwrap());
    let outputs = store.output_count().unwrap();
    let expected_outputs = block.miner_tx.prefix.vout.len()
        + txs
            .iter()
            .map(|(_, blob)| Transaction::from_bytes(blob).unwrap().prefix.vout.len())
            .sum::<usize>();
    assert_eq!(outputs, expected_outputs as u64);
    let first_tx = Transaction::from_bytes(&txs[0].1).unwrap();
    let TxIn::Key { k_image, .. } = &first_tx.prefix.vin[0] else {
        panic!("key input");
    };
    assert_eq!(store.key_image_spent_at(k_image).unwrap(), Some(0));
    // Coinbase outputs carry `zeroCommit(amount)`.
    let coinbase = store.output(0).unwrap().unwrap();
    assert_eq!(
        coinbase.commitment,
        zephyr_crypto::pedersen::zero_commitment(block.miner_tx.prefix.vout[0].amount).0
    );

    store.set_reserve_info(r#"{"status":"OK"}"#).unwrap();

    // The same transaction again is a duplicate.
    let mut duplicate = record_for(1, &block, &blob, &txs[..1]);
    duplicate.hash = [0x99; 32];
    assert!(matches!(
        store.commit_block(&duplicate),
        Err(NodeError::DuplicateTransaction(_))
    ));
    // A different transaction spending the same key image is a double spend.
    let mut respend = first_tx.clone();
    respend.prefix.extra.push(0);
    let mut respend_record = record_for(1, &block, &blob, &[(respend.hash(), respend.to_bytes())]);
    respend_record.hash = [0x98; 32];
    assert!(matches!(
        store.commit_block(&respend_record),
        Err(NodeError::KeyImageSpent(_))
    ));
    // Neither failed commit changed the store.
    assert_eq!(store.output_count().unwrap(), outputs);
    assert_eq!(store.tip().unwrap(), Some((0, block.id())));
    assert!(store.reserve_info().unwrap().is_some());

    // A clean block on top, then roll it back.
    let mut next = BlockRecord::new(1, [0x77; 32]);
    let mut empty = block.clone();
    empty.tx_hashes.clear();
    empty.miner_tx = miner_tx(1);
    next.block_blob = Some(empty.to_bytes());
    next.transactions = vec![(respend.hash(), respend.to_bytes())];
    next.tx_hashes = vec![respend.hash()];
    // The respend is still a double spend in a fresh block.
    assert!(matches!(
        store.commit_block(&next),
        Err(NodeError::KeyImageSpent(_))
    ));
    next.transactions.clear();
    next.tx_hashes.clear();
    store.commit_block(&next).unwrap();
    // Committing a block drops the cached reserve info.
    assert!(store.reserve_info().unwrap().is_none());
    assert_eq!(store.output_count().unwrap(), outputs + 1);
    store.set_reserve_info(r#"{"status":"OK"}"#).unwrap();
    store.pop_blocks(0).unwrap();
    assert_eq!(store.output_count().unwrap(), outputs);
    assert!(store.reserve_info().unwrap().is_none());
    assert!(store.ledger_complete().unwrap());

    // Popping the golden block too (re-seed a parent first) releases its
    // key images and outputs.
    let store = NodeStore::in_memory().unwrap();
    let mut genesis = BlockRecord::new(0, [0x01; 32]);
    let mut genesis_block = block.clone();
    genesis_block.tx_hashes.clear();
    genesis_block.miner_tx = miner_tx(0);
    genesis.block_blob = Some(genesis_block.to_bytes());
    store.commit_block(&genesis).unwrap();
    store
        .commit_block(&record_for(1, &block, &blob, &txs))
        .unwrap();
    assert_eq!(store.key_image_spent_at(k_image).unwrap(), Some(1));
    store.pop_blocks(0).unwrap();
    assert_eq!(store.key_image_spent_at(k_image).unwrap(), None);
    assert_eq!(store.output_count().unwrap(), 1);
    assert!(!store.has_transaction(&txs[0].0).unwrap());
    // Re-applying succeeds once the rollback released everything.
    store
        .commit_block(&record_for(1, &block, &blob, &txs))
        .unwrap();
}

/// A store that started mid chain, or a block without its body, leaves the
/// output index incomplete, which production refuses for transactions.
#[test]
fn zr_02_ledger_completeness_tracks_gaps() {
    let store = NodeStore::in_memory().unwrap();
    store
        .commit_block(&BlockRecord::new(5, [0x05; 32]))
        .unwrap();
    assert!(!store.ledger_complete().unwrap());

    let store = genesis_synced_store();
    assert!(store.ledger_complete().unwrap());
    let mut headless = BlockRecord::new(1, [0x06; 32]);
    headless.block_blob = None;
    store.commit_block(&headless).unwrap();
    assert!(!store.ledger_complete().unwrap());
}
