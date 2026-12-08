//! Wallet ledger security regressions.
//!
//! `ZEPH-SB-025` (zephyr-security-benchmark): `wallet2::balance_per_subaddress`
//! dropped pending cross-account self transfers and credited the burnt amount
//! of a pending conversion back to the source asset. The Rust ledger never
//! credits unconfirmed destinations: a pending spend only removes its inputs,
//! and value reappears only as scanned outputs with their real asset and
//! subaddress. These tests pin that conservative accounting.

use zephyr_crypto::{Hash, KeyDerivation, KeyImage, PublicKey, SecretKey};
use zephyr_primitives::{Asset, COIN};
use zephyr_wallet::{BalanceTracker, OwnedOutput};

fn output(seed: u8, asset: Asset, amount: u64, subaddress: Option<(u32, u32)>) -> OwnedOutput {
    OwnedOutput {
        tx_hash: Hash([seed; 32]),
        output_index: 0,
        asset,
        amount,
        public_key: PublicKey([seed; 32]),
        derivation: KeyDerivation([seed; 32]),
        subaddress,
        height: 100,
        key_image: Some(KeyImage([seed; 32])),
        coinbase: false,
        unlock_time: 0,
        global_output_index: u64::from(seed),
        asset_output_index: u64::from(seed),
        mask: SecretKey([seed; 32]),
    }
}

#[test]
fn zeph_sb_025_pending_conversion_never_credits_the_source_asset() {
    let mut tracker = BalanceTracker::new();
    tracker.insert(output(1, Asset::Zph, 10 * COIN, None));
    tracker.insert(output(2, Asset::Zph, 3 * COIN, None));
    let before = tracker.balances_at(200);
    assert_eq!(before.zph.total_atomic, 13 * COIN);

    // A ZPH -> ZSD conversion spends output 1 and is still in the pool.
    tracker.record_spent_key_image(KeyImage([1; 32]), 200);
    let pending = tracker.balances_at(200);
    assert_eq!(pending.zph.total_atomic, 3 * COIN);
    assert_eq!(pending.zsd.total_atomic, 0);

    // Once mined, the minted ZSD and the ZPH change appear as real outputs,
    // each under its own asset.
    tracker.insert(output(3, Asset::Zsd, 25 * COIN, None));
    tracker.insert(output(4, Asset::Zph, 4 * COIN, None));
    let confirmed = tracker.balances_at(220);
    assert_eq!(confirmed.zph.total_atomic, 7 * COIN);
    assert_eq!(confirmed.zsd.total_atomic, 25 * COIN);
}

#[test]
fn zeph_sb_025_cross_account_self_transfer_is_credited_once_mined() {
    let mut tracker = BalanceTracker::new();
    tracker.insert(output(10, Asset::Zph, 5 * COIN, Some((0, 0))));
    tracker.record_spent_key_image(KeyImage([10; 32]), 200);
    assert_eq!(tracker.balances_at(200).zph.total_atomic, 0);
    // The transfer to account 1 is credited to that account's subaddress.
    let received = output(11, Asset::Zph, 4 * COIN, Some((1, 0)));
    tracker.insert(received.clone());
    assert_eq!(tracker.balances_at(220).zph.total_atomic, 4 * COIN);
    let owner = tracker
        .outputs()
        .find(|tracked| tracked.tx_hash == received.tx_hash)
        .and_then(|tracked| tracked.subaddress);
    assert_eq!(owner, Some((1, 0)));
}

#[test]
fn balance_totals_saturate_instead_of_overflowing() {
    let mut tracker = BalanceTracker::new();
    tracker.insert(output(20, Asset::Zph, u64::MAX, None));
    tracker.insert(output(21, Asset::Zph, u64::MAX, None));
    assert_eq!(tracker.balances_at(200).zph.total_atomic, u64::MAX);
}
