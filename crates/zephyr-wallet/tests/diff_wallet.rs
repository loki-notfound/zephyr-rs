//! Differential and state-machine tests for the multi-asset wallet scanner.

use std::path::PathBuf;

use serde::Deserialize;
use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::{
    add_secret_keys, commitment_mask, decode_ecdh_v2, derivation_to_secret_key, derive_public_key,
    derive_secret_key, derive_view_tag, encode_ecdh_v2, from_hex, generate_key_image,
    key_derivation, public_key_from_secret, subaddress_public_keys, subaddress_secret_key, to_hex,
    Address, AddressKind, KeyDerivation, PublicKey, SecretKey, ViewTag,
};
use zephyr_primitives::types::{
    rct_type, Block, BlockHeader, Transaction, TransactionPrefix, TxIn, TxOut, TxOutTarget,
};
use zephyr_primitives::{Asset, Network};
use zephyr_wallet::{
    BalanceTracker, ScannableTransaction, WalletScanner, COINBASE_UNLOCK_BLOCKS,
    NORMAL_UNLOCK_BLOCKS,
};

#[derive(Deserialize)]
struct WalletVectors {
    network: String,
    spend_secret: String,
    view_secret: String,
    spend_public: String,
    view_public: String,
    standard_address: String,
    subaddresses: Vec<SubaddressVector>,
    integrated_addresses: Vec<IntegratedVector>,
    tx_key: TxKeyVector,
    primary_outputs: Vec<OutputVector>,
    subaddress_outputs: Vec<OutputVector>,
    ecdh_outputs: Vec<EcdhVector>,
}

#[derive(Deserialize)]
struct SubaddressVector {
    major: u32,
    minor: u32,
    spend_public: String,
    view_public: String,
    address: String,
}

#[derive(Deserialize)]
struct IntegratedVector {
    payment_id: String,
    address: String,
}

#[derive(Deserialize)]
struct TxKeyVector {
    tx_secret: String,
    tx_public: String,
}

#[derive(Deserialize)]
struct OutputVector {
    index: u64,
    derivation: String,
    public_key: String,
    view_tag: u8,
    key_image: String,
}

#[derive(Deserialize)]
struct EcdhVector {
    asset: String,
    index: u64,
    masked_amount: String,
    amount: u64,
    mask: String,
}

fn vectors() -> WalletVectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/wallet_vectors.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes32(value: &str) -> [u8; 32] {
    from_hex(value).unwrap().try_into().unwrap()
}

fn public(value: &str) -> PublicKey {
    PublicKey(bytes32(value))
}

fn secret(value: &str) -> SecretKey {
    SecretKey(bytes32(value))
}

#[test]
fn wallet_vectors_match_reference_crypto() {
    let vectors = vectors();
    let spend_secret = secret(&vectors.spend_secret);
    let view_secret = secret(&vectors.view_secret);
    let spend_public = public_key_from_secret(&spend_secret);
    let view_public = public_key_from_secret(&view_secret);
    assert_eq!(to_hex(&spend_public.0), vectors.spend_public);
    assert_eq!(to_hex(&view_public.0), vectors.view_public);

    let network = Network::parse(&vectors.network).unwrap();
    let standard = Address {
        network,
        kind: AddressKind::Standard,
        spend: spend_public,
        view: view_public,
        payment_id: None,
    };
    assert_eq!(standard.encode(), vectors.standard_address);
    assert_eq!(
        Address::decode(&vectors.standard_address).unwrap(),
        standard
    );

    for expected in &vectors.subaddresses {
        let (spend, view) =
            subaddress_public_keys(&spend_public, &view_secret, expected.major, expected.minor)
                .unwrap();
        assert_eq!(to_hex(&spend.0), expected.spend_public);
        assert_eq!(to_hex(&view.0), expected.view_public);
        let address = Address {
            network,
            kind: AddressKind::Subaddress,
            spend,
            view,
            payment_id: None,
        };
        assert_eq!(address.encode(), expected.address);
        assert_eq!(Address::decode(&expected.address).unwrap(), address);
    }

    for expected in &vectors.integrated_addresses {
        let address = Address {
            network,
            kind: AddressKind::Integrated,
            spend: spend_public,
            view: view_public,
            payment_id: Some(from_hex(&expected.payment_id).unwrap().try_into().unwrap()),
        };
        assert_eq!(address.encode(), expected.address);
        assert_eq!(Address::decode(&expected.address).unwrap(), address);
    }

    let tx_public = public(&vectors.tx_key.tx_public);
    assert_eq!(
        to_hex(&public_key_from_secret(&secret(&vectors.tx_key.tx_secret)).0),
        vectors.tx_key.tx_public
    );
    let derivation = key_derivation(&tx_public, &view_secret).unwrap();
    let expected_derivation = KeyDerivation(bytes32(&vectors.primary_outputs[0].derivation));
    assert_eq!(derivation, expected_derivation);

    for expected in &vectors.primary_outputs {
        check_output(&derivation, &spend_secret, spend_public, expected);
    }
    let subaddress_secret =
        add_secret_keys(&spend_secret, &subaddress_secret_key(&view_secret, 0, 1));
    let (subaddress_spend, _) = subaddress_public_keys(&spend_public, &view_secret, 0, 1).unwrap();
    for expected in &vectors.subaddress_outputs {
        check_output(&derivation, &subaddress_secret, subaddress_spend, expected);
    }

    for expected in &vectors.ecdh_outputs {
        let masked: [u8; 8] = from_hex(&expected.masked_amount)
            .unwrap()
            .try_into()
            .unwrap();
        let shared = derivation_to_secret_key(&derivation, expected.index);
        let decoded = decode_ecdh_v2(masked, &shared);
        assert_eq!(decoded.amount, expected.amount, "asset {}", expected.asset);
        assert_eq!(
            to_hex(&decoded.mask.0),
            expected.mask,
            "asset {}",
            expected.asset
        );
    }
}

fn check_output(
    derivation: &KeyDerivation,
    base_secret: &SecretKey,
    base_public: PublicKey,
    expected: &OutputVector,
) {
    let output_public = derive_public_key(derivation, expected.index, &base_public).unwrap();
    assert_eq!(to_hex(&output_public.0), expected.public_key);
    assert_eq!(
        derive_view_tag(derivation, expected.index).0,
        expected.view_tag
    );
    let output_secret = derive_secret_key(derivation, expected.index, base_secret);
    let image = generate_key_image(&output_public, &output_secret).unwrap();
    assert_eq!(to_hex(&image.0), expected.key_image);
}

#[test]
fn scanner_decrypts_every_asset_in_view_only_mode() {
    let vectors = vectors();
    let spend_secret = secret(&vectors.spend_secret);
    let view_secret = secret(&vectors.view_secret);
    let spend_public = public_key_from_secret(&spend_secret);
    let tx_public = public(&vectors.tx_key.tx_public);
    let derivation = key_derivation(&tx_public, &view_secret).unwrap();

    let mut outputs = Vec::new();
    let mut masked = Vec::new();
    for expected in &vectors.ecdh_outputs {
        let key = derive_public_key(&derivation, expected.index, &spend_public).unwrap();
        let view_tag = derive_view_tag(&derivation, expected.index);
        outputs.push(output(asset(&expected.asset), key, view_tag, 0));
        // outPk = mask * G + amount * H with the C++ golden mask.
        let commitment = CommitmentOpening::new(secret(&expected.mask), expected.amount)
            .commitment()
            .0;
        masked.push((
            from_hex(&expected.masked_amount)
                .unwrap()
                .try_into()
                .unwrap(),
            commitment,
        ));
    }
    let tx = transaction(tx_public, Vec::new(), outputs, Some(masked));

    let view_only = WalletScanner::new(Network::Mainnet, spend_public, view_secret.clone(), &[]);
    assert!(view_only.is_view_only());
    let candidate = ScannableTransaction::from_transaction(&tx).unwrap();
    let owned = view_only.scan_transaction(&candidate, 1).unwrap();
    assert_eq!(owned.len(), 4);
    for (found, expected) in owned.iter().zip(&vectors.ecdh_outputs) {
        assert_eq!(found.asset, asset(&expected.asset));
        assert_eq!(found.amount, expected.amount);
        assert!(found.key_image.is_none());
        assert!(!found.coinbase);
    }

    let spend = WalletScanner::new_with_spend_key(Network::Mainnet, spend_secret, view_secret, &[]);
    assert!(!spend.is_view_only());
    let owned = spend.scan_transaction(&candidate, 1).unwrap();
    assert!(owned.iter().all(|output| output.key_image.is_some()));
}

#[test]
fn additional_transaction_keys_are_scanned() {
    let vectors = vectors();
    let spend_secret = secret(&vectors.spend_secret);
    let view_secret = secret(&vectors.view_secret);
    let spend_public = public_key_from_secret(&spend_secret);
    let tx_public = public(&vectors.tx_key.tx_public);
    let mut additional_secret = bytes32(&vectors.tx_key.tx_secret);
    additional_secret[0] ^= 1;
    let additional_public = public_key_from_secret(&SecretKey(additional_secret));
    let derivation = key_derivation(&additional_public, &view_secret).unwrap();
    let key = derive_public_key(&derivation, 0, &spend_public).unwrap();
    let view_tag = derive_view_tag(&derivation, 0);

    // A plaintext amount is only trusted on a miner transaction.
    let mut tx = transaction(
        tx_public,
        vec![TxIn::Gen { height: 1 }],
        vec![output(Asset::Zph, key, view_tag, 42)],
        None,
    );
    let mut extra = vec![0x01];
    extra.extend_from_slice(&tx_public.0);
    extra.extend_from_slice(&[0x04, 0x01]);
    extra.extend_from_slice(&additional_public.0);
    tx.prefix.extra = extra;

    let scanner = WalletScanner::new(Network::Mainnet, spend_public, view_secret, &[]);
    let candidate = ScannableTransaction::from_transaction(&tx).unwrap();
    assert_eq!(candidate.additional_tx_public_keys, vec![additional_public]);
    let owned = scanner.scan_transaction(&candidate, 1).unwrap();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].amount, 42);
    assert_eq!(owned[0].derivation, derivation);
}

#[test]
fn reorg_rollback_restores_spent_outputs_and_balances() {
    let vectors = vectors();
    let spend_secret = secret(&vectors.spend_secret);
    let view_secret = secret(&vectors.view_secret);
    let scanner =
        WalletScanner::new_with_spend_key(Network::Mainnet, spend_secret, view_secret.clone(), &[]);
    let spend_public = scanner_spend_public(&scanner);
    let tx_secret_1 = secret(&vectors.tx_key.tx_secret);
    let tx_public_1 = public_key_from_secret(&tx_secret_1);
    let mut tx_secret_2 = bytes32(&vectors.tx_key.tx_secret);
    tx_secret_2[0] ^= 1;
    let tx_public_2 = public_key_from_secret(&SecretKey(tx_secret_2));
    let mut tx_secret_3 = bytes32(&vectors.tx_key.tx_secret);
    tx_secret_3[0] ^= 2;
    let tx_public_3 = public_key_from_secret(&SecretKey(tx_secret_3));
    let derivation_1 = key_derivation(&tx_public_1, &view_secret).unwrap();
    let derivation_2 = key_derivation(&tx_public_2, &view_secret).unwrap();
    let derivation_3 = key_derivation(&tx_public_3, &view_secret).unwrap();

    // Block 1 creates one coinbase ZPH output and three RingCT outputs. Every
    // output has its own one-time key.
    let coinbase = output(
        Asset::Zph,
        derive_public_key(&derivation_3, 0, &spend_public).unwrap(),
        derive_view_tag(&derivation_3, 0),
        100,
    );
    let (normal_zsd, zsd_amount) = rct_output(Asset::Zsd, &derivation_1, 0, &spend_public, 50);
    let (normal_zrs, zrs_amount) = rct_output(Asset::Zrs, &derivation_1, 1, &spend_public, 25);
    let (normal_zys, zys_amount) = rct_output(Asset::Zys, &derivation_1, 2, &spend_public, 10);
    let miner = transaction(
        tx_public_3,
        vec![TxIn::Gen { height: 1 }],
        vec![coinbase],
        None,
    );
    let normal = transaction(
        tx_public_1,
        Vec::new(),
        vec![normal_zsd, normal_zrs, normal_zys],
        Some(vec![zsd_amount, zrs_amount, zys_amount]),
    );
    let block_1 = block(1, miner);
    let mut tracker = BalanceTracker::new();
    tracker
        .scan_block(&scanner, 1, &block_1, &[normal])
        .unwrap();

    assert_eq!(tracker.balances().zph.total_atomic, 100);
    assert_eq!(tracker.balances().zsd.total_atomic, 50);
    assert_eq!(tracker.balances().zrs.total_atomic, 25);
    assert_eq!(tracker.balances().zys.total_atomic, 10);
    assert_eq!(tracker.balances().zsd.unlocked_atomic, 0);
    assert_eq!(tracker.balances_at(11).zsd.unlocked_atomic, 50);
    assert_eq!(tracker.balances_at(11).zph.unlocked_atomic, 0);
    assert_eq!(tracker.balances_at(61).zph.unlocked_atomic, 100);
    assert_eq!(NORMAL_UNLOCK_BLOCKS, 10);
    assert_eq!(COINBASE_UNLOCK_BLOCKS, 60);

    let zsd_image = tracker
        .outputs()
        .find(|output| output.asset == Asset::Zsd)
        .unwrap()
        .key_image
        .unwrap();
    let (replacement, replacement_amount) =
        rct_output(Asset::Zsd, &derivation_2, 0, &spend_public, 75);
    let spend_tx = transaction(
        tx_public_2,
        vec![TxIn::Key {
            amount: 0,
            asset_type: b"ZSD".to_vec(),
            key_offsets: vec![1],
            k_image: zsd_image.0,
        }],
        vec![replacement],
        Some(vec![replacement_amount]),
    );
    let mut miner_secret_2 = bytes32(&vectors.tx_key.tx_secret);
    miner_secret_2[0] ^= 3;
    let block_2 = block(
        2,
        transaction(
            public_key_from_secret(&SecretKey(miner_secret_2)),
            vec![TxIn::Gen { height: 2 }],
            vec![],
            None,
        ),
    );
    tracker
        .scan_block(&scanner, 2, &block_2, std::slice::from_ref(&spend_tx))
        .unwrap();
    assert_eq!(tracker.balances().zsd.total_atomic, 75);
    assert_eq!(tracker.spent_key_images().count(), 1);

    assert_eq!(tracker.pop_blocks(1).unwrap(), 1);
    assert_eq!(tracker.balances().zsd.total_atomic, 50);
    assert_eq!(tracker.spent_key_images().count(), 0);
    assert_eq!(tracker.tip_height(), 1);

    // Replaying the same block reproduces the exact post-spend state.
    tracker
        .scan_block(&scanner, 2, &block_2, &[spend_tx])
        .unwrap();
    assert_eq!(tracker.balances().zsd.total_atomic, 75);
    assert_eq!(tracker.spent_key_images().count(), 1);
    assert!(tracker.pop_blocks(3).is_err());
}

/// A RingCT output paying `amount` of `asset` to `spend_public`, with its
/// encrypted amount and genuine `outPk` commitment.
fn rct_output(
    asset: Asset,
    derivation: &KeyDerivation,
    index: u64,
    spend_public: &PublicKey,
    amount: u64,
) -> (TxOut, ([u8; 8], [u8; 32])) {
    let shared = derivation_to_secret_key(derivation, index);
    let commitment = CommitmentOpening::new(commitment_mask(&shared), amount).commitment();
    (
        output(
            asset,
            derive_public_key(derivation, index, spend_public).unwrap(),
            derive_view_tag(derivation, index),
            0,
        ),
        (encode_ecdh_v2(amount, &shared), commitment.0),
    )
}

fn scanner_spend_public(scanner: &WalletScanner) -> PublicKey {
    scanner.spend_public()
}

fn asset(name: &str) -> Asset {
    Asset::parse_any(name).unwrap()
}

fn output(asset: Asset, key: PublicKey, view_tag: ViewTag, amount: u64) -> TxOut {
    TxOut {
        amount,
        target: TxOutTarget::TaggedKey {
            key: key.0,
            asset_type: asset.ticker().as_bytes().to_vec(),
            view_tag: view_tag.0,
        },
    }
}

fn transaction(
    tx_public: PublicKey,
    vin: Vec<TxIn>,
    vout: Vec<TxOut>,
    encrypted: Option<Vec<([u8; 8], [u8; 32])>>,
) -> Transaction {
    let mut extra = vec![0x01];
    extra.extend_from_slice(&tx_public.0);
    let rct_base = match encrypted {
        Some(amounts) => {
            let mut base = vec![rct_type::BULLETPROOF_PLUS, 0];
            for (amount, _) in &amounts {
                base.extend_from_slice(amount);
            }
            for (_, out_pk) in &amounts {
                base.extend_from_slice(out_pk);
            }
            base
        }
        None => vec![rct_type::NULL],
    };
    Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: 0,
            vin,
            vout,
            extra,
            pricing_record_height: 0,
            amount_burnt: 0,
            amount_minted: 0,
        },
        signatures: Vec::new(),
        rct_base,
        rct_prunable: Vec::new(),
    }
}

fn block(_height: u64, miner_tx: Transaction) -> Block {
    Block {
        header: BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp: 0,
            prev_id: [0_u8; 32],
            nonce: 0,
            pricing_record: Vec::new(),
        },
        miner_tx,
        tx_hashes: Vec::new(),
    }
}
