//! End-to-end `wallet2` parity tests for the pure Rust transaction builder.
//!
//! A mock chain stands in for C++ `zephyrd`: it serves a per-asset RingCT
//! output distribution and `/get_outs.bin` ring members, with the wallet's
//! own outputs embedded among thousands of decoys. Every test then checks
//! what C++ would check:
//!
//! * the blob round-trips through `zephyr-primitives` byte for byte;
//! * `verRctSemanticsSimple2` (commitment balance, conversion `maskSums`,
//!   minted amount, Bulletproof+) and every CLSAG verify;
//! * the recipient's scanner finds its output with the right asset and
//!   amount, and the sender's scanner finds its change;
//! * the prefix carries the Zephyr fields (`version 3`, asset tags,
//!   `pricing_record_height`, `amount_burnt`, `amount_minted`).

use std::collections::HashMap;

use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::ringct::{tx_asset_flow, tx_asset_types, TxAssetFlow};
use zephyr_crypto::{
    commitment_mask, derivation_to_secret_key, derive_public_key, derive_view_tag, encode_ecdh_v2,
    encrypt_payment_id, key_derivation, public_key_from_secret, subaddress_public_keys, Address,
    AddressKind, Hash, PublicKey, SecretKey,
};
use zephyr_djed::{conversion_rate, converted_amount, TransactionType};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::hardforks::HF_VERSION_V11;
use zephyr_primitives::{Asset, Network, Transaction, TxIn, TxOutTarget, COIN};
use zephyr_wallet::{
    BalanceTracker, ConversionContext, Destination, FeeParams, OutputSource, RingMember,
    ScannableOutput, ScannableTransaction, TransferRequest, TxBuilder, WalletError, WalletScanner,
    DEFAULT_RING_SIZE,
};

const BLOCKS: u64 = 600;
const OUTPUTS_PER_BLOCK: u64 = 2;
const HEIGHT: u64 = BLOCKS + 20;

fn secret(seed: u64) -> SecretKey {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[8] = 1;
    SecretKey(bytes)
}

struct Wallet {
    scanner: WalletScanner,
    tracker: BalanceTracker,
}

impl Wallet {
    fn new(seed: u64) -> Self {
        let scanner = WalletScanner::new_with_spend_key(
            Network::Mainnet,
            secret(seed),
            secret(seed + 1),
            &[(0, 1), (1, 0), (1, 1)],
        );
        Self {
            scanner,
            tracker: BalanceTracker::new(),
        }
    }

    fn address(&self) -> Address {
        self.scanner.primary_address()
    }

    fn subaddress(&self, major: u32, minor: u32) -> Address {
        let (spend, view) = subaddress_public_keys(
            &self.scanner.spend_public(),
            self.scanner.view_secret(),
            major,
            minor,
        )
        .unwrap();
        Address {
            network: Network::Mainnet,
            kind: AddressKind::Subaddress,
            spend,
            view,
            payment_id: None,
        }
    }
}

/// Mock `zephyrd`: per-asset output lists indexed by asset-specific index.
struct MockChain {
    outputs: HashMap<Asset, Vec<RingMember>>,
    requests: usize,
}

impl MockChain {
    fn new() -> Self {
        let mut outputs = HashMap::new();
        let mut next_global = 0;
        for (ordinal, asset) in Asset::ALL.iter().enumerate() {
            let mut list = Vec::new();
            for index in 0..BLOCKS * OUTPUTS_PER_BLOCK {
                list.push(RingMember {
                    global_index: next_global,
                    key: public_key_from_secret(&secret(10_000 + index * 8 + ordinal as u64)),
                    commitment: CommitmentOpening::new(secret(index + 77), index).commitment(),
                    unlocked: true,
                });
                next_global += 1;
            }
            outputs.insert(*asset, list);
        }
        Self {
            outputs,
            requests: 0,
        }
    }

    /// Fund `wallet` with an output of `amount` at a random asset index,
    /// returning the scanned owned output's key image.
    fn fund(&mut self, wallet: &mut Wallet, asset: Asset, amount: u64, seed: u64, minor: u32) {
        let tx_secret = secret(50_000 + seed);
        let target = if minor == 0 {
            wallet.address()
        } else {
            wallet.subaddress(0, minor)
        };
        let tx_public = if minor == 0 {
            public_key_from_secret(&tx_secret)
        } else {
            zephyr_crypto::scalar_mult_key(&target.spend, &tx_secret).unwrap()
        };
        let derivation = key_derivation(&target.view, &tx_secret).unwrap();
        let amount_key = derivation_to_secret_key(&derivation, 0);
        let key = derive_public_key(&derivation, 0, &target.spend).unwrap();
        let commitment = CommitmentOpening::new(commitment_mask(&amount_key), amount).commitment();
        let tx = ScannableTransaction {
            hash: Hash([seed as u8; 32]),
            tx_public_key: tx_public,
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
        let mut owned = wallet.scanner.scan_transaction(&tx, 100).unwrap();
        assert_eq!(owned.len(), 1);
        let mut output = owned.remove(0);
        assert_eq!(output.amount, amount);
        // Place the real output deep inside the asset's distribution.
        let list = self.outputs.get_mut(&asset).unwrap();
        let asset_index = (seed * 37 + 101) % (list.len() as u64 - 50);
        let global = list[asset_index as usize].global_index;
        list[asset_index as usize] = RingMember {
            global_index: global,
            key,
            commitment,
            unlocked: true,
        };
        output.set_output_indices(global, asset_index);
        wallet.tracker.insert(output);
    }
}

impl OutputSource for MockChain {
    fn rct_offsets(&mut self, asset: Asset) -> Result<Vec<u64>, WalletError> {
        let total = self.outputs[&asset].len() as u64;
        Ok((1..=BLOCKS).map(|block| block * total / BLOCKS).collect())
    }

    fn ring_members(
        &mut self,
        asset: Asset,
        asset_indices: &[u64],
    ) -> Result<Vec<RingMember>, WalletError> {
        self.requests += 1;
        // The request must be sorted so the daemon cannot spot the real one.
        assert!(asset_indices.windows(2).all(|pair| pair[0] <= pair[1]));
        let list = &self.outputs[&asset];
        Ok(asset_indices
            .iter()
            .map(|index| list[*index as usize])
            .collect())
    }
}

fn pricing_record() -> PricingRecord {
    PricingRecord {
        spot: 2_500_000_000_000,
        moving_average: 2_400_000_000_000,
        stable: 400_000_000_000,
        stable_ma: 410_000_000_000,
        reserve: 1_300_000_000_000,
        reserve_ma: 1_250_000_000_000,
        reserve_ratio: 5_000_000_000_000,
        reserve_ratio_ma: 5_000_000_000_000,
        yield_price: 1_050_000_000_000,
        timestamp: 1_700_000_000,
        signature: [0_u8; 64],
    }
}

fn request(source: Asset, destination: Asset, destinations: Vec<Destination>) -> TransferRequest {
    TransferRequest {
        source_asset: source,
        destination_asset: destination,
        destinations,
        account: 0,
        subaddr_indices: Vec::new(),
        fee: FeeParams {
            base_fee: 20_000,
            quantization_mask: 10_000,
        },
        unlock_time: 0,
        ring_size: DEFAULT_RING_SIZE,
        blockchain_height: HEIGHT,
        adjusted_time: 1_700_000_000,
        hf_version: HF_VERSION_V11,
        conversion: (source != destination).then(|| ConversionContext {
            pricing_record: pricing_record(),
            pricing_record_height: HEIGHT - 1,
            supply: None,
            history: Vec::new(),
        }),
    }
}

/// Scan a built transaction with a wallet, returning (asset, amount) pairs.
fn received(wallet: &Wallet, tx: &Transaction) -> Vec<(Asset, u64)> {
    let candidate = ScannableTransaction::from_transaction(tx).unwrap();
    let mut found: Vec<(Asset, u64)> = wallet
        .scanner
        .scan_transaction(&candidate, HEIGHT)
        .unwrap()
        .into_iter()
        .filter(|output| output.amount > 0)
        .map(|output| (output.asset, output.amount))
        .collect();
    found.sort();
    found
}

fn assert_wire_and_consensus(tx: &Transaction, source: Asset, destination: Asset) {
    let blob = tx.to_bytes();
    let decoded = Transaction::from_bytes(&blob).expect("blob parses");
    assert_eq!(decoded.to_bytes(), blob);
    assert_eq!(decoded.hash(), tx.hash());
    assert_eq!(decoded.prefix.version, 3);
    let typed = decoded.rct().expect("typed rct");
    assert_eq!(typed.base_bytes().unwrap(), decoded.rct_base);
    for input in &decoded.prefix.vin {
        let TxIn::Key {
            amount,
            asset_type,
            key_offsets,
            ..
        } = input
        else {
            panic!("key inputs only");
        };
        assert_eq!(*amount, 0);
        assert_eq!(asset_type.as_slice(), source.ticker().as_bytes());
        assert_eq!(key_offsets.len(), DEFAULT_RING_SIZE);
    }
    for output in &decoded.prefix.vout {
        assert_eq!(output.amount, 0);
        assert!(matches!(output.target, TxOutTarget::TaggedKey { .. }));
    }
    let (from, to) = tx_asset_types(&decoded).unwrap();
    let flow = tx_asset_flow(&from, &to).unwrap();
    if source == destination {
        assert_eq!(flow, TxAssetFlow::Transfer(source));
        assert_eq!(decoded.prefix.amount_burnt, 0);
        assert_eq!(decoded.prefix.pricing_record_height, 0);
        assert!(typed.base.mask_sums.is_none());
    } else {
        assert_eq!(flow, TxAssetFlow::Conversion(source, destination));
        assert_eq!(decoded.prefix.pricing_record_height, HEIGHT - 1);
        assert!(typed.base.mask_sums.is_some());
    }
}

#[test]
fn standard_transfers_for_all_four_assets() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(1);
    let recipient = Wallet::new(100);
    for (seed, asset) in Asset::ALL.iter().enumerate() {
        chain.fund(&mut sender, *asset, 50 * COIN, seed as u64, 0);
    }
    for asset in Asset::ALL {
        let amount = 12 * COIN + 345_678;
        let request = request(
            asset,
            asset,
            vec![Destination {
                address: recipient.address(),
                amount,
            }],
        );
        let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
        let built = builder.transfer(&request, &mut chain).unwrap();
        built.verify().unwrap();
        assert_wire_and_consensus(&built.tx, asset, asset);
        assert_eq!(built.tx.prefix.vin.len(), 1);
        assert_eq!(built.tx.prefix.vout.len(), 2);
        assert_eq!(built.amount + built.fee + built.change, 50 * COIN);
        assert_eq!(received(&recipient, &built.tx), vec![(asset, amount)]);
        assert_eq!(received(&sender, &built.tx), vec![(asset, built.change)]);
        // Two outputs carry the dummy encrypted payment id nonce.
        assert_eq!(built.tx.prefix.extra.len(), 33 + 11);
        // Fee covers the real weight at the requested fee per byte.
        assert!(built.fee >= built.weight * request.fee.base_fee);
    }
}

#[test]
fn all_six_conversions_balance_and_mint_exactly() {
    let pr = pricing_record();
    for (seed, tx_type) in TransactionType::ALL.iter().enumerate() {
        let (source, destination) = tx_type.assets();
        let mut chain = MockChain::new();
        let mut wallet = Wallet::new(10 + seed as u64);
        chain.fund(&mut wallet, source, 40 * COIN, 1 + seed as u64, 0);
        let burnt = 7 * COIN + 1_200_000_000; // 7.0012, four decimals
        let request = request(
            source,
            destination,
            vec![Destination {
                address: wallet.address(),
                amount: burnt,
            }],
        );
        let builder = TxBuilder::new(&wallet.scanner, &wallet.tracker).unwrap();
        let built = builder.transfer(&request, &mut chain).unwrap();
        built.verify().unwrap();
        assert_wire_and_consensus(&built.tx, source, destination);

        let rate = conversion_rate(*tx_type, &pr, HF_VERSION_V11).unwrap();
        let minted = converted_amount(*tx_type, burnt, &pr, HF_VERSION_V11);
        assert_eq!(built.conversion_rate, Some(rate));
        assert_eq!(built.tx.prefix.amount_burnt, burnt);
        assert_eq!(built.tx.prefix.amount_minted, minted);
        assert_eq!(
            u128::from(minted) * u128::from(COIN),
            u128::from(burnt) * u128::from(rate)
        );
        // Destination, change, and the two conversion dummies.
        assert_eq!(built.tx.prefix.vout.len(), 4);
        // The converting wallet receives the minted asset plus its change.
        let mut expected = vec![(destination, minted), (source, built.change)];
        expected.sort();
        assert_eq!(received(&wallet, &built.tx), expected);
        assert_eq!(built.fee + burnt + built.change, 40 * COIN);
    }
}

#[test]
fn conversions_reject_more_than_four_decimals_and_wrong_rates() {
    let mut chain = MockChain::new();
    let mut wallet = Wallet::new(30);
    chain.fund(&mut wallet, Asset::Zph, 40 * COIN, 3, 0);
    let request = request(
        Asset::Zph,
        Asset::Zsd,
        vec![Destination {
            address: wallet.address(),
            amount: COIN + 1,
        }],
    );
    let builder = TxBuilder::new(&wallet.scanner, &wallet.tracker).unwrap();
    let error = builder.transfer(&request, &mut chain).unwrap_err();
    assert!(error.to_string().contains("4 decimal places"), "{error}");

    let mut ok = request.clone();
    ok.destinations[0].amount = COIN;
    let built = builder.transfer(&ok, &mut chain).unwrap();
    // A verifier using another rate must reject the transaction.
    let wrong = built.conversion_rate.unwrap() + 10_000;
    assert!(zephyr_wallet::verify_transaction(&built.tx, &built.rings, Some(wrong)).is_err());
}

#[test]
fn multi_output_split_uses_disjoint_inputs_and_subaddresses() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(40);
    let recipient = Wallet::new(400);
    for seed in 0..4 {
        chain.fund(&mut sender, Asset::Zsd, 10 * COIN, 10 + seed, 0);
    }
    // 20 destinations: two transactions under the 16 output cap.
    let destinations: Vec<Destination> = (0..20)
        .map(|index| Destination {
            address: if index % 2 == 0 {
                recipient.address()
            } else {
                recipient.subaddress(1, 1)
            },
            amount: COIN / 10 + index,
        })
        .collect();
    let request = request(Asset::Zsd, Asset::Zsd, destinations.clone());
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    let built = builder.transfer_split(&request, &mut chain).unwrap();
    assert_eq!(built.len(), 2);
    let mut images = std::collections::HashSet::new();
    let mut total_received = 0;
    for tx in &built {
        tx.verify().unwrap();
        assert_wire_and_consensus(&tx.tx, Asset::Zsd, Asset::Zsd);
        for image in &tx.spent_key_images {
            assert!(images.insert(*image), "inputs must be disjoint");
        }
        // Mixed standard and subaddress recipients need additional keys.
        assert_eq!(tx.additional_tx_keys.len(), tx.tx.prefix.vout.len());
        total_received += received(&recipient, &tx.tx)
            .iter()
            .map(|(_, amount)| amount)
            .sum::<u64>();
    }
    let sent: u64 = destinations
        .iter()
        .map(|destination| destination.amount)
        .sum();
    assert_eq!(total_received, sent);
}

#[test]
fn single_subaddress_destination_uses_r_times_d() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(50);
    let recipient = Wallet::new(500);
    chain.fund(&mut sender, Asset::Zph, 10 * COIN, 20, 0);
    let target = recipient.subaddress(0, 1);
    let request = request(
        Asset::Zph,
        Asset::Zph,
        vec![Destination {
            address: target,
            amount: 3 * COIN,
        }],
    );
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    let built = builder.transfer(&request, &mut chain).unwrap();
    built.verify().unwrap();
    // R = r * D, no additional keys.
    let expected_r = zephyr_crypto::scalar_mult_key(&target.spend, &built.tx_key).unwrap();
    assert_eq!(&built.tx.prefix.extra[1..33], &expected_r.0);
    assert!(built.additional_tx_keys.is_empty());
    assert_eq!(
        received(&recipient, &built.tx),
        vec![(Asset::Zph, 3 * COIN)]
    );
    // Change still derives as a * R for the sender.
    assert_eq!(
        received(&sender, &built.tx),
        vec![(Asset::Zph, built.change)]
    );
}

#[test]
fn integrated_address_payment_id_is_encrypted_for_the_recipient() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(60);
    let recipient = Wallet::new(600);
    chain.fund(&mut sender, Asset::Zph, 10 * COIN, 30, 0);
    let mut integrated = recipient.address();
    integrated.kind = AddressKind::Integrated;
    integrated.payment_id = Some(*b"zephyrid");
    let request = request(
        Asset::Zph,
        Asset::Zph,
        vec![Destination {
            address: integrated,
            amount: COIN,
        }],
    );
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    let built = builder.transfer(&request, &mut chain).unwrap();
    let extra = &built.tx.prefix.extra;
    assert_eq!(extra[33..36], [0x02, 0x09, 0x01]);
    let mut encrypted = [0_u8; 8];
    encrypted.copy_from_slice(&extra[36..44]);
    let tx_public = PublicKey(extra[1..33].try_into().unwrap());
    let decrypted =
        encrypt_payment_id(encrypted, &tx_public, recipient.scanner.view_secret()).unwrap();
    assert_eq!(&decrypted, b"zephyrid");
}

#[test]
fn sweep_all_spends_every_unlocked_output() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(70);
    let recipient = Wallet::new(700);
    for seed in 0..3 {
        chain.fund(&mut sender, Asset::Zrs, 2 * COIN, 40 + seed, 0);
    }
    let request = request(Asset::Zrs, Asset::Zrs, Vec::new());
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    let built = builder
        .sweep_all(&request, &mut chain, recipient.address(), 2, 0)
        .unwrap();
    assert_eq!(built.len(), 1);
    let tx = &built[0];
    tx.verify().unwrap();
    assert_eq!(tx.tx.prefix.vin.len(), 3);
    assert_eq!(tx.change, 0);
    assert_eq!(tx.amount + tx.fee, 6 * COIN);
    let got: u64 = received(&recipient, &tx.tx)
        .iter()
        .map(|(_, amount)| amount)
        .sum();
    assert_eq!(got, tx.amount);
}

#[test]
fn view_only_wallets_cannot_build() {
    let scanner = WalletScanner::new(
        Network::Mainnet,
        public_key_from_secret(&secret(80)),
        secret(81),
        &[],
    );
    let tracker = BalanceTracker::new();
    assert!(matches!(
        TxBuilder::new(&scanner, &tracker),
        Err(WalletError::ViewOnlyWallet)
    ));
}

#[test]
fn locked_outputs_and_insufficient_funds_are_refused() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(90);
    chain.fund(&mut sender, Asset::Zph, COIN, 50, 0);
    let mut req = request(
        Asset::Zph,
        Asset::Zph,
        vec![Destination {
            address: sender.address(),
            amount: 2 * COIN,
        }],
    );
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    assert!(builder.transfer(&req, &mut chain).is_err());
    // At height 105 the output from height 100 is still inside the 10 block age.
    req.destinations[0].amount = COIN / 2;
    req.blockchain_height = 105;
    assert!(builder.transfer(&req, &mut chain).is_err());
}

/// `ZEPH-SB-006`: C++ `genRctSimple` bound a reference to `amount_keys[0]`
/// when a transaction had no outputs. The Rust builder must refuse an empty
/// destination list with an error, never index into it.
#[test]
fn zeph_sb_006_empty_destinations_are_refused_without_panicking() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(140);
    chain.fund(&mut sender, Asset::Zph, 5 * COIN, 61, 0);
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    for (source, destination) in [(Asset::Zph, Asset::Zph), (Asset::Zph, Asset::Zsd)] {
        let req = request(source, destination, Vec::new());
        assert!(builder.transfer(&req, &mut chain).is_err());
    }
}

/// A daemon that answers `get_outs` with duplicated global indices (two
/// different keys for one index).
struct DuplicatingChain(MockChain);

impl OutputSource for DuplicatingChain {
    fn rct_offsets(&mut self, asset: Asset) -> Result<Vec<u64>, WalletError> {
        self.0.rct_offsets(asset)
    }

    fn ring_members(
        &mut self,
        asset: Asset,
        asset_indices: &[u64],
    ) -> Result<Vec<RingMember>, WalletError> {
        let mut members = self.0.ring_members(asset, asset_indices)?;
        let reused = members
            .iter()
            .map(|member| member.global_index)
            .find(|index| *index % 2 == 1)
            .unwrap_or(1);
        for member in &mut members {
            if member.global_index % 2 == 1 {
                member.global_index = reused;
            }
        }
        Ok(members)
    }
}

/// Ground truth `SB-015` (`wallet2::get_outs`): every ring member must have a
/// distinct global index, whatever the daemon returns. Otherwise a ring
/// carries a zero relative offset, which marks the transaction as built by a
/// manipulated wallet and is rejected by the network.
///
/// A daemon reusing global ids for different requested indices is now
/// refused outright (`ZR-16`): asset-specific indices and global ids rise
/// together, so a reply that breaks that order is attacker-chosen.
#[test]
fn rings_never_repeat_a_global_index_from_a_hostile_daemon() {
    let mut chain = DuplicatingChain(MockChain::new());
    let mut sender = Wallet::new(150);
    chain.0.fund(&mut sender, Asset::Zph, 5 * COIN, 71, 0);
    let receiver = Wallet::new(160);
    let req = request(
        Asset::Zph,
        Asset::Zph,
        vec![Destination {
            address: receiver.address(),
            amount: COIN,
        }],
    );
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    let error = builder
        .transfer(&req, &mut chain)
        .expect_err("a reply with repeated global ids is refused");
    assert!(error.to_string().contains("out of order"), "{error}");
}

/// C++ `Blockchain::check_fee` for a transaction carrying `fee` in `asset`
/// with `tvc.pr` (empty for transfers) and the minimum `needed` ZPH fee.
fn cxx_check_fee(asset: Asset, fee: u64, pr: &PricingRecord, needed: u64) -> bool {
    let zeph_fee = zephyr_djed::fee_in_zeph_equivalent(asset.ticker(), fee, pr, HF_VERSION_V11);
    zeph_fee != 0 && zeph_fee >= needed - needed / 50
}

/// `ZEPH-RS-13` (verified against C++, not changed): same-asset `ZSD`,
/// `ZRS`, and `ZYS` transfers pay the ZPH-denominated fee number in the
/// transferred asset. wallet2 converts only when `source_asset !=
/// dest_asset`, and for a transfer the daemon's `tvc.pr` is empty, so
/// `get_fee_in_zeph_equivalent` returns the fee unchanged before
/// `check_fee`. With this pricing record the conversion would change every
/// fee, which is exactly what must not happen.
#[test]
fn zeph_rs_13_same_asset_fees_match_cxx_check_fee() {
    let pr = pricing_record();
    let empty = PricingRecord::default();
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(170);
    let recipient = Wallet::new(171);
    for (seed, asset) in [Asset::Zsd, Asset::Zrs, Asset::Zys].iter().enumerate() {
        chain.fund(&mut sender, *asset, 30 * COIN, 80 + seed as u64, 0);
        chain.fund(&mut sender, *asset, 5 * COIN, 90 + seed as u64, 0);
    }
    for asset in [Asset::Zsd, Asset::Zrs, Asset::Zys] {
        let req = request(
            asset,
            asset,
            vec![Destination {
                address: recipient.address(),
                amount: 2 * COIN,
            }],
        );
        let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
        let built = builder.transfer(&req, &mut chain).unwrap();
        built.verify().unwrap();
        let needed = zephyr_wallet::tx_builder::calculate_fee_from_weight(
            req.fee.base_fee,
            built.weight,
            req.fee.quantization_mask,
        );
        assert_eq!(built.fee, needed, "{asset}");
        assert_ne!(
            zephyr_djed::fee_in_asset_equivalent(asset.ticker(), needed, &pr, HF_VERSION_V11),
            needed,
            "the pricing record would change the fee for {asset}"
        );
        assert!(cxx_check_fee(asset, built.fee, &empty, needed), "{asset}");

        let swept = builder
            .sweep_all(&req, &mut chain, recipient.address(), 2, 0)
            .unwrap();
        for tx in &swept {
            tx.verify().unwrap();
            let needed = zephyr_wallet::tx_builder::calculate_fee_from_weight(
                req.fee.base_fee,
                tx.weight,
                req.fee.quantization_mask,
            );
            assert_eq!(tx.fee, needed, "sweep {asset}");
            assert!(
                cxx_check_fee(asset, tx.fee, &empty, needed),
                "sweep {asset}"
            );
        }
    }
}

/// Conversions pay `get_fee_in_asset_equivalent` of the ZPH fee in the
/// source asset, which C++ converts back with the transaction's pricing
/// record before `check_fee`.
#[test]
fn conversion_fees_are_asset_equivalent() {
    let pr = pricing_record();
    for (seed, (source, destination)) in [
        (Asset::Zsd, Asset::Zys),
        (Asset::Zrs, Asset::Zph),
        (Asset::Zph, Asset::Zsd),
    ]
    .iter()
    .enumerate()
    {
        let mut chain = MockChain::new();
        let mut wallet = Wallet::new(180 + seed as u64);
        chain.fund(&mut wallet, *source, 40 * COIN, 100 + seed as u64, 0);
        let req = request(
            *source,
            *destination,
            vec![Destination {
                address: wallet.address(),
                amount: COIN,
            }],
        );
        let builder = TxBuilder::new(&wallet.scanner, &wallet.tracker).unwrap();
        let built = builder.transfer(&req, &mut chain).unwrap();
        let needed = zephyr_wallet::tx_builder::calculate_fee_from_weight(
            req.fee.base_fee,
            built.weight,
            req.fee.quantization_mask,
        );
        let expected =
            zephyr_djed::fee_in_asset_equivalent(source.ticker(), needed, &pr, HF_VERSION_V11);
        assert!(built.fee >= expected, "{source}->{destination}");
        assert!(
            cxx_check_fee(*source, built.fee, &pr, needed),
            "{source}->{destination}"
        );
    }
}

/// `ZEPH-RS-23`: `sweep_all` to an integrated address over several outputs
/// carries the payment id once (encrypted in extra) instead of failing with
/// "a single payment id is allowed per transaction".
#[test]
fn zeph_rs_23_sweep_all_to_an_integrated_address_with_many_outputs() {
    let mut chain = MockChain::new();
    let mut sender = Wallet::new(190);
    let recipient = Wallet::new(191);
    for seed in 0..2 {
        chain.fund(&mut sender, Asset::Zph, 3 * COIN, 110 + seed, 0);
    }
    let mut integrated = recipient.address();
    integrated.kind = AddressKind::Integrated;
    integrated.payment_id = Some(*b"sweep-id");
    let req = request(Asset::Zph, Asset::Zph, Vec::new());
    let builder = TxBuilder::new(&sender.scanner, &sender.tracker).unwrap();
    let built = builder
        .sweep_all(&req, &mut chain, integrated, 4, 0)
        .expect("multi-output sweep to an integrated address");
    assert_eq!(built.len(), 1);
    let tx = &built[0];
    tx.verify().unwrap();
    assert_eq!(tx.tx.prefix.vout.len(), 4);
    // One encrypted payment id nonce, decryptable by the recipient.
    let extra = &tx.tx.prefix.extra;
    assert_eq!(extra[33..36], [0x02, 0x09, 0x01]);
    let mut encrypted = [0_u8; 8];
    encrypted.copy_from_slice(&extra[36..44]);
    let tx_public = PublicKey(extra[1..33].try_into().unwrap());
    let decrypted =
        encrypt_payment_id(encrypted, &tx_public, recipient.scanner.view_secret()).unwrap();
    assert_eq!(&decrypted, b"sweep-id");
    let got: u64 = received(&recipient, &tx.tx)
        .iter()
        .map(|(_, amount)| amount)
        .sum();
    assert_eq!(got, tx.amount);
}
