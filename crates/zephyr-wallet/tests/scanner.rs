use zephyr_crypto::{
    derive_public_key, derive_view_tag, key_derivation, public_key_from_secret, Hash, PublicKey,
    SecretKey,
};
use zephyr_primitives::{Asset, Network};
use zephyr_wallet::{
    BalanceTracker, OwnedOutput, ScannableOutput, ScannableTransaction, WalletScanner,
};

fn secret(byte: u8) -> SecretKey {
    let mut bytes = [byte; 32];
    bytes[31] = 0;
    SecretKey::from_bytes(bytes).unwrap()
}

fn sample_output(
    tx_public: &PublicKey,
    view_secret: &SecretKey,
    spend_public: &PublicKey,
    index: u64,
) -> ScannableOutput {
    let derivation = key_derivation(tx_public, view_secret).unwrap();
    let key = derive_public_key(&derivation, index, spend_public).unwrap();
    let view_tag = derive_view_tag(&derivation, index);
    ScannableOutput {
        asset: Asset::Zph,
        index,
        key,
        view_tag,
        amount: 1_000,
        rct_amount: None,
        out_pk: None,
    }
}

#[test]
fn scanner_claims_primary_and_subaddress_outputs() {
    let spend_secret = secret(1);
    let view_secret = secret(2);
    let spend_public = public_key_from_secret(&spend_secret);
    let tx_secret = secret(3);
    let tx_public = public_key_from_secret(&tx_secret);

    let scanner = WalletScanner::new(
        Network::Mainnet,
        spend_public,
        view_secret.clone(),
        &[(0, 1)],
    );
    let subaddress_spend = scanner.subaddresses()[0].spend;

    let primary = sample_output(&tx_public, &view_secret, &spend_public, 0);
    let subaddress = sample_output(&tx_public, &view_secret, &subaddress_spend, 1);
    let foreign = sample_output(
        &tx_public,
        &view_secret,
        &public_key_from_secret(&secret(4)),
        2,
    );

    let tx = ScannableTransaction {
        hash: Hash([7; 32]),
        tx_public_key: tx_public,
        additional_tx_public_keys: Vec::new(),
        outputs: vec![primary, subaddress, foreign],
        // Plaintext amounts are only trusted on the miner transaction.
        coinbase: true,
        unlock_time: 0,
    };
    let owned = scanner.scan_transaction(&tx, 10).unwrap();
    assert_eq!(owned.len(), 2);
    assert_eq!(owned[0].subaddress, None);
    assert_eq!(owned[1].subaddress, Some((0, 1)));
    assert_eq!(owned[0].amount(), 1_000);
}

#[test]
fn tracker_rolls_back_reorg_above_height() {
    let mut tracker = BalanceTracker::new();
    for height in 1..=5 {
        tracker.insert(OwnedOutput {
            tx_hash: Hash([height as u8; 32]),
            output_index: 0,
            asset: Asset::Zph,
            amount: 100,
            // Distinct one-time keys: outputs sharing a key are the burning
            // bug and are deduplicated by the ledger.
            public_key: public_key_from_secret(&secret(10 + height as u8)),
            derivation: zephyr_crypto::KeyDerivation([0; 32]),
            subaddress: None,
            height,
            key_image: None,
            coinbase: false,
            unlock_time: 0,
            global_output_index: 0,
            asset_output_index: 0,
            mask: zephyr_crypto::SecretKey::default(),
        });
    }
    assert_eq!(tracker.balances().zph.total_atomic, 500);
    assert_eq!(tracker.rollback_above(3).unwrap(), 2);
    assert_eq!(tracker.tip_height(), 3);
    assert_eq!(tracker.balances().zph.total_atomic, 300);
    assert!(tracker.rollback_above(10).is_err());
}
