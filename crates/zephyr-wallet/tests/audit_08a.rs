//! Prompt 08a regressions for `zephyr-wallet`: commitment opening, trusted
//! amounts, tolerant `tx.extra` parsing, the burning bug, key image
//! accounting, transfer history keys, and pending spend expiry.

use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::{
    commitment_mask, derivation_to_secret_key, derive_public_key, derive_view_tag, encode_ecdh_v2,
    key_derivation, public_key_from_secret, Hash, KeyDerivation, KeyImage, PublicKey, SecretKey,
};
use zephyr_primitives::types::{
    rct_type, Block, BlockHeader, Transaction, TransactionPrefix, TxIn, TxOut, TxOutTarget,
};
use zephyr_primitives::{Asset, Network, COIN};
use zephyr_wallet::{
    transaction_key_images, BalanceTracker, InsertOutcome, OwnedOutput, ScannableTransaction,
    TransferKind, TransferRecord, WalletError, WalletScanner, PENDING_SPEND_EXPIRY_BLOCKS,
};

fn secret(seed: u64) -> SecretKey {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[8] = 1;
    SecretKey(bytes)
}

struct Fixture {
    scanner: WalletScanner,
}

impl Fixture {
    fn new() -> Self {
        Self {
            scanner: WalletScanner::new_with_spend_key(
                Network::Mainnet,
                secret(1),
                secret(2),
                &[(0, 1)],
            ),
        }
    }

    fn spend_public(&self) -> PublicKey {
        self.scanner.spend_public()
    }

    fn view_public(&self) -> PublicKey {
        public_key_from_secret(self.scanner.view_secret())
    }
}

/// One output paying `fixture` with transaction secret `tx_secret`. The ECDH
/// field encrypts `claimed` while `outPk` commits to `committed`.
fn rct_payment(
    fixture: &Fixture,
    tx_secret: &SecretKey,
    index: u64,
    claimed: u64,
    committed: u64,
) -> (TxOut, [u8; 8], [u8; 32]) {
    let derivation = key_derivation(&fixture.view_public(), tx_secret).unwrap();
    let shared = derivation_to_secret_key(&derivation, index);
    let key = derive_public_key(&derivation, index, &fixture.spend_public()).unwrap();
    let out = TxOut {
        amount: 0,
        target: TxOutTarget::TaggedKey {
            key: key.0,
            asset_type: b"ZPH".to_vec(),
            view_tag: derive_view_tag(&derivation, index).0,
        },
    };
    let commitment = CommitmentOpening::new(commitment_mask(&shared), committed).commitment();
    (out, encode_ecdh_v2(claimed, &shared), commitment.0)
}

fn pubkey_extra(tx_secret: &SecretKey) -> Vec<u8> {
    let mut extra = vec![0x01];
    extra.extend_from_slice(&public_key_from_secret(tx_secret).0);
    extra
}

fn rct_tx(vin: Vec<TxIn>, outputs: Vec<(TxOut, [u8; 8], [u8; 32])>, extra: Vec<u8>) -> Transaction {
    let mut rct_base = vec![rct_type::BULLETPROOF_PLUS, 0];
    for (_, amount, _) in &outputs {
        rct_base.extend_from_slice(amount);
    }
    for (_, _, commitment) in &outputs {
        rct_base.extend_from_slice(commitment);
    }
    Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: 0,
            vin,
            vout: outputs.into_iter().map(|(out, _, _)| out).collect(),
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

fn key_input(image: u8) -> TxIn {
    TxIn::Key {
        amount: 0,
        asset_type: b"ZPH".to_vec(),
        key_offsets: vec![1],
        k_image: [image; 32],
    }
}

fn miner(height: u64) -> Transaction {
    Transaction {
        prefix: TransactionPrefix {
            version: 2,
            unlock_time: height + 60,
            vin: vec![TxIn::Gen { height }],
            vout: Vec::new(),
            extra: pubkey_extra(&secret(9_000 + height)),
            pricing_record_height: 0,
            amount_burnt: 0,
            amount_minted: 0,
        },
        signatures: Vec::new(),
        rct_base: vec![rct_type::NULL],
        rct_prunable: Vec::new(),
    }
}

fn block(height: u64) -> Block {
    Block {
        header: BlockHeader {
            major_version: 11,
            minor_version: 11,
            timestamp: 0,
            prev_id: [0; 32],
            nonce: 0,
            pricing_record: Vec::new(),
        },
        miner_tx: miner(height),
        tx_hashes: Vec::new(),
    }
}

/// `ZEPH-RS-05` / `ZR-01` (P0): the ECDH amount is chosen by the sender and
/// not bound by consensus. A transaction whose ECDH field claims one million
/// ZPH against a commitment to one atomic unit must be ignored: never
/// credited to the balance and never selected for spending.
#[test]
fn zeph_rs_05_forged_ecdh_amount_is_never_credited() {
    let fixture = Fixture::new();
    let tx_secret = secret(500);
    let forged = rct_tx(
        vec![key_input(1)],
        vec![rct_payment(&fixture, &tx_secret, 0, 1_000_000 * COIN, 1)],
        pubkey_extra(&tx_secret),
    );
    let candidate = ScannableTransaction::from_transaction(&forged).unwrap();
    assert!(candidate.outputs[0].rct_amount.is_some());
    assert!(fixture
        .scanner
        .scan_transaction(&candidate, 10)
        .unwrap()
        .is_empty());

    let mut tracker = BalanceTracker::new();
    tracker
        .scan_block(&fixture.scanner, 10, &block(10), &[forged])
        .unwrap();
    assert_eq!(tracker.len(), 0);
    assert_eq!(tracker.balances_at(100).zph.total_atomic, 0);
    assert!(tracker.spendable_outputs(Asset::Zph, 100, 0).is_empty());

    // The same output with an honest commitment is credited.
    let honest = rct_tx(
        vec![key_input(2)],
        vec![rct_payment(&fixture, &tx_secret, 0, 7 * COIN, 7 * COIN)],
        pubkey_extra(&tx_secret),
    );
    tracker
        .scan_block(&fixture.scanner, 11, &block(11), &[honest])
        .unwrap();
    assert_eq!(tracker.balances_at(100).zph.total_atomic, 7 * COIN);
    assert_eq!(tracker.spendable_outputs(Asset::Zph, 100, 0).len(), 1);
}

/// `ZEPH-RS-05`: plaintext amounts are trusted only on the miner
/// transaction. A non-coinbase transaction with `RCTTypeNull` cannot credit
/// its cleartext `vout.amount`, and zero amounts are skipped like wallet2's
/// "Invalid output amount, skipping".
#[test]
fn zeph_rs_05_plaintext_amounts_need_a_coinbase_and_zero_is_skipped() {
    let fixture = Fixture::new();
    let tx_secret = secret(501);
    let derivation = key_derivation(&fixture.view_public(), &tx_secret).unwrap();
    let key = derive_public_key(&derivation, 0, &fixture.spend_public()).unwrap();
    let plain_out = TxOut {
        amount: 5 * COIN,
        target: TxOutTarget::TaggedKey {
            key: key.0,
            asset_type: b"ZPH".to_vec(),
            view_tag: derive_view_tag(&derivation, 0).0,
        },
    };
    let mut plain = rct_tx(vec![key_input(3)], Vec::new(), pubkey_extra(&tx_secret));
    plain.prefix.vout = vec![plain_out.clone()];
    plain.rct_base = vec![rct_type::NULL];
    assert!(matches!(
        ScannableTransaction::from_transaction(&plain),
        Err(WalletError::InvalidRct)
    ));
    let mut tracker = BalanceTracker::new();
    tracker
        .scan_block(&fixture.scanner, 10, &block(10), &[plain.clone()])
        .unwrap();
    assert_eq!(tracker.len(), 0);

    // As a coinbase the same output is credited.
    let mut coinbase = plain;
    coinbase.prefix.vin = vec![TxIn::Gen { height: 10 }];
    let candidate = ScannableTransaction::from_transaction(&coinbase).unwrap();
    let owned = fixture.scanner.scan_transaction(&candidate, 10).unwrap();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].amount, 5 * COIN);

    // Zero-amount RingCT and coinbase outputs are ignored.
    let zero = rct_tx(
        vec![key_input(4)],
        vec![rct_payment(&fixture, &secret(502), 0, 0, 0)],
        pubkey_extra(&secret(502)),
    );
    let candidate = ScannableTransaction::from_transaction(&zero).unwrap();
    assert!(fixture
        .scanner
        .scan_transaction(&candidate, 10)
        .unwrap()
        .is_empty());
    let mut zero_coinbase = coinbase;
    zero_coinbase.prefix.vout[0].amount = 0;
    let candidate = ScannableTransaction::from_transaction(&zero_coinbase).unwrap();
    assert!(fixture
        .scanner
        .scan_transaction(&candidate, 10)
        .unwrap()
        .is_empty());
}

/// A 32 byte string that is not a curve point.
fn non_point() -> [u8; 32] {
    (0_u8..=255)
        .map(|byte| {
            let mut bytes = [0_u8; 32];
            bytes[0] = byte;
            bytes[1] = 0x5a;
            bytes
        })
        .find(|bytes| PublicKey::from_bytes(*bytes).is_err())
        .unwrap()
}

/// `ZEPH-RS-09` / `ZR-07` (P1): unparseable extra fields and invalid
/// transaction public keys never stop a refresh. Extra is parsed like
/// `parse_tx_extra` (partial parses are kept, the merge mining tag is a
/// length-prefixed string), and the block's valid owned output is credited.
#[test]
fn zeph_rs_09_odd_extra_and_bad_pubkeys_never_halt_scanning() {
    let fixture = Fixture::new();

    // Unknown tag 0xfe first: parsing stops, no public key is found.
    let mut junk_first = vec![0xfe, 0x99, 0x01];
    junk_first.extend_from_slice(&pubkey_extra(&secret(600)));
    let junk_tx = rct_tx(
        vec![key_input(10)],
        vec![rct_payment(&fixture, &secret(600), 0, COIN, COIN)],
        junk_first,
    );
    assert!(matches!(
        ScannableTransaction::from_transaction(&junk_tx),
        Err(WalletError::MissingTxPublicKey)
    ));

    // Public key first, then an unknown tag and trailing garbage: the
    // partially parsed key is used and the output is found.
    let mut junk_after = pubkey_extra(&secret(601));
    junk_after.extend_from_slice(&[0xfe, 0xff, 0x00, 0x13]);
    let partial_tx = rct_tx(
        vec![key_input(11)],
        vec![rct_payment(&fixture, &secret(601), 0, 2 * COIN, 2 * COIN)],
        junk_after,
    );

    // A merge mining tag before the key: `0x03, len, varint depth, root`.
    let mut merge_mining = vec![0x03, 33, 0x05];
    merge_mining.extend_from_slice(&[0xab; 32]);
    merge_mining.extend_from_slice(&pubkey_extra(&secret(602)));
    let mm_tx = rct_tx(
        vec![key_input(12)],
        vec![rct_payment(&fixture, &secret(602), 0, 3 * COIN, 3 * COIN)],
        merge_mining,
    );
    let candidate = ScannableTransaction::from_transaction(&mm_tx).unwrap();
    assert_eq!(
        candidate.tx_public_key,
        public_key_from_secret(&secret(602))
    );

    // A transaction public key that is not a curve point.
    let mut bad_key = vec![0x01];
    bad_key.extend_from_slice(&non_point());
    let bad_tx = rct_tx(
        vec![key_input(13)],
        vec![rct_payment(&fixture, &secret(603), 0, COIN, COIN)],
        bad_key,
    );
    let candidate = ScannableTransaction::from_transaction(&bad_tx).unwrap();
    assert!(fixture
        .scanner
        .scan_transaction(&candidate, 20)
        .unwrap()
        .is_empty());

    // Padding must be all zeros to the end (tx_extra_padding).
    let mut padded = pubkey_extra(&secret(604));
    padded.extend_from_slice(&[0, 0, 0]);
    let padded_tx = rct_tx(
        vec![key_input(14)],
        vec![rct_payment(&fixture, &secret(604), 0, 4 * COIN, 4 * COIN)],
        padded,
    );

    let valid = rct_tx(
        vec![key_input(15)],
        vec![rct_payment(&fixture, &secret(605), 0, 5 * COIN, 5 * COIN)],
        pubkey_extra(&secret(605)),
    );
    let mut tracker = BalanceTracker::new();
    let discovered = tracker
        .scan_block(
            &fixture.scanner,
            20,
            &block(20),
            &[junk_tx, partial_tx, mm_tx, bad_tx, padded_tx, valid],
        )
        .expect("one block with odd transactions still scans");
    assert_eq!(discovered, 4);
    assert_eq!(tracker.tip_height(), 20);
    assert_eq!(
        tracker.balances_at(100).zph.total_atomic,
        (2 + 3 + 4 + 5) * COIN
    );
    // Key images of every transaction were still recorded.
    assert_eq!(tracker.spent_key_images().count(), 6);
}

fn owned(seed: u8, key: u8, amount: u64, height: u64) -> OwnedOutput {
    OwnedOutput {
        tx_hash: Hash([seed; 32]),
        output_index: 0,
        asset: Asset::Zph,
        amount,
        public_key: PublicKey([key; 32]),
        derivation: KeyDerivation([seed; 32]),
        subaddress: None,
        height,
        key_image: Some(KeyImage([key; 32])),
        coinbase: false,
        unlock_time: 0,
        global_output_index: u64::from(seed),
        asset_output_index: u64::from(seed),
        mask: SecretKey([seed; 32]),
    }
}

/// `ZEPH-RS-10` / `ZR-08` (P1): two outputs with the same one-time key share
/// one key image, so only one can ever be spent. Like wallet2's `m_pub_keys`
/// check, the duplicate is never credited twice: a smaller or equal
/// duplicate is ignored, a larger one replaces an unspent original, and a
/// duplicate arriving after the original was spent is ignored.
#[test]
fn zeph_rs_10_burning_bug_never_double_credits() {
    let mut tracker = BalanceTracker::new();
    assert_eq!(
        tracker.insert(owned(1, 7, 10 * COIN, 100)),
        InsertOutcome::Added
    );
    assert_eq!(
        tracker.insert(owned(2, 7, 10 * COIN, 101)),
        InsertOutcome::Ignored
    );
    assert_eq!(
        tracker.insert(owned(3, 7, 4 * COIN, 102)),
        InsertOutcome::Ignored
    );
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 10 * COIN);
    assert_eq!(tracker.spendable_outputs(Asset::Zph, 200, 0).len(), 1);

    // A larger duplicate replaces the unspent smaller one.
    assert_eq!(
        tracker.insert(owned(4, 7, 12 * COIN, 103)),
        InsertOutcome::Replaced
    );
    assert_eq!(tracker.len(), 1);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 12 * COIN);

    // Once spent, no duplicate is credited, however large.
    tracker.record_spent_key_image(KeyImage([7; 32]), 150);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 0);
    assert_eq!(
        tracker.insert(owned(5, 7, 50 * COIN, 160)),
        InsertOutcome::Ignored
    );
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 0);
    assert!(tracker.spendable_outputs(Asset::Zph, 200, 0).is_empty());

    // Exact rescans of a known output are ignored.
    assert_eq!(
        tracker.insert(owned(4, 7, 12 * COIN, 103)),
        InsertOutcome::Ignored
    );
}

/// `ZEPH-RS-10`: an output whose key image was already seen spent on chain
/// (scanned after the spend, as during a rescan from a later checkpoint) is
/// recorded as spent instead of unspent.
#[test]
fn zeph_rs_10_outputs_with_spent_key_images_insert_as_spent() {
    let mut tracker = BalanceTracker::new();
    tracker.record_spent_key_image(KeyImage([8; 32]), 120);
    assert_eq!(
        tracker.insert(owned(1, 8, 3 * COIN, 100)),
        InsertOutcome::Added
    );
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 0);
    assert!(tracker.spendable_outputs(Asset::Zph, 200, 0).is_empty());
    tracker.pop_blocks(110).unwrap();
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 3 * COIN);
}

/// `ZEPH-RS-10`: a transaction spending one key image twice is invalid; it
/// is ignored entirely rather than trusted for either spend.
#[test]
fn zeph_rs_10_duplicate_key_images_in_one_transaction_are_ignored() {
    let fixture = Fixture::new();
    let tx = rct_tx(
        vec![key_input(21), key_input(22), key_input(21)],
        vec![rct_payment(&fixture, &secret(700), 0, COIN, COIN)],
        pubkey_extra(&secret(700)),
    );
    assert!(transaction_key_images(&tx).is_none());
    let good = rct_tx(vec![key_input(23)], Vec::new(), pubkey_extra(&secret(701)));
    assert_eq!(
        transaction_key_images(&good).unwrap(),
        vec![KeyImage([23; 32])]
    );

    let mut tracker = BalanceTracker::new();
    tracker.insert(owned(1, 21, COIN, 5));
    tracker
        .scan_block(&fixture.scanner, 10, &block(10), &[tx])
        .unwrap();
    assert_eq!(tracker.spent_key_images().count(), 0);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, COIN);
    assert_eq!(tracker.len(), 1);
}

fn record(
    txid: u8,
    kind: TransferKind,
    asset: Asset,
    subaddress: (u32, u32),
    amount: u64,
) -> TransferRecord {
    TransferRecord {
        txid: Hash([txid; 32]),
        payment_id: "0000000000000000".to_owned(),
        asset,
        height: 50,
        timestamp: 0,
        amount,
        amounts: vec![amount],
        fee: 0,
        note: String::new(),
        destinations: Vec::new(),
        kind,
        unlock_time: 0,
        locked: true,
        subaddr_index: subaddress,
        subaddr_indices: vec![subaddress],
        address: String::new(),
        double_spend_seen: false,
    }
}

/// `ZEPH-RS-19`: one transaction paying two subaddresses, or two assets, of
/// this wallet keeps one history entry per destination; rescanning replaces
/// entries instead of duplicating them.
#[test]
fn zeph_rs_19_history_keeps_every_subaddress_and_asset() {
    let mut tracker = BalanceTracker::new();
    tracker.record_transfer(record(1, TransferKind::In, Asset::Zph, (0, 1), 5));
    tracker.record_transfer(record(1, TransferKind::In, Asset::Zph, (0, 2), 7));
    tracker.record_transfer(record(1, TransferKind::In, Asset::Zsd, (0, 2), 9));
    assert_eq!(tracker.transfers_by_txid(&Hash([1; 32])).len(), 3);
    tracker.record_transfer(record(1, TransferKind::In, Asset::Zph, (0, 2), 8));
    let entries = tracker.transfers_by_txid(&Hash([1; 32]));
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().any(|entry| entry.amount == 8));
    assert!(entries.iter().any(|entry| entry.amount == 5));
}

/// `ZEPH-RS-14` / `ZR-18`: a submitted spend locks its inputs in a pending
/// table that a reorg cannot clear. If it never confirms, it is released
/// after `PENDING_SPEND_EXPIRY_BLOCKS` and its history entry becomes failed.
#[test]
fn zr_18_pending_spends_survive_reorgs_and_expire() {
    let mut tracker = BalanceTracker::new();
    tracker.insert(owned(1, 30, 6 * COIN, 100));
    tracker.insert(owned(2, 31, 4 * COIN, 100));
    tracker.record_tx_keys(Hash([9; 32]), vec![SecretKey([1; 32])]);
    tracker.record_pending_spend(KeyImage([30; 32]), Hash([9; 32]), 150);
    let mut pending = record(9, TransferKind::Pending, Asset::Zph, (0, 0), 5 * COIN);
    pending.height = 0;
    tracker.record_transfer(pending);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 4 * COIN);
    assert_eq!(tracker.spendable_outputs(Asset::Zph, 200, 0).len(), 1);

    // An unrelated key image moves the tip; a reorg below it leaves the
    // pending spend in place.
    tracker.record_spent_key_image(KeyImage([99; 32]), 145);
    tracker.pop_blocks(140).unwrap();
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 4 * COIN);

    assert!(tracker
        .stale_pending_txids(150 + PENDING_SPEND_EXPIRY_BLOCKS - 1)
        .is_empty());
    assert_eq!(
        tracker.stale_pending_txids(150 + PENDING_SPEND_EXPIRY_BLOCKS),
        vec![Hash([9; 32])]
    );
    assert_eq!(tracker.fail_pending_transaction(&Hash([9; 32])), 1);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 10 * COIN);
    assert_eq!(tracker.transfers()[0].kind, TransferKind::Failed);
    // The transaction key is kept for proofs.
    assert!(tracker.tx_keys(&Hash([9; 32])).is_some());
}

/// `ZEPH-RS-14`: when our own confirmed spend is reorged out it goes back to
/// pending (its history keeps the destinations), while a spend merely
/// observed on chain is restored unspent exactly like `detach_blockchain`.
#[test]
fn zeph_rs_14_reorged_own_spends_return_to_pending() {
    let mut tracker = BalanceTracker::new();
    tracker.insert(owned(1, 40, 6 * COIN, 100));
    tracker.insert(owned(2, 41, 4 * COIN, 100));
    let txid = Hash([12; 32]);
    tracker.record_pending_spend(KeyImage([40; 32]), txid, 150);
    tracker.confirm_spent_key_image(KeyImage([40; 32]), 155);
    let mut out = record(12, TransferKind::Out, Asset::Zph, (0, 0), 5 * COIN);
    out.height = 155;
    out.destinations = vec![zephyr_wallet::TransferDestination {
        amount: 5 * COIN,
        address: "dest".to_owned(),
    }];
    tracker.record_transfer(out);
    // Observed (not submitted) spend of the other output.
    tracker.confirm_spent_key_image(KeyImage([41; 32]), 156);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 0);

    tracker.pop_blocks(152).unwrap();
    // Ours stays locked as pending, the observed one is unspent again.
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 4 * COIN);
    assert_eq!(tracker.pending_spends().count(), 1);
    let history = tracker.transfers_by_txid(&txid);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, TransferKind::Pending);
    assert_eq!(history[0].destinations.len(), 1);

    // Re-mined: confirmed again.
    tracker.confirm_spent_key_image(KeyImage([40; 32]), 158);
    assert_eq!(tracker.pending_spends().count(), 0);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 4 * COIN);
}
