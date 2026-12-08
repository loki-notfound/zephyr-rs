//! Differential RingCT verification against transactions built by C++
//! `wallet2` and accepted by C++ `zephyrd`.
//!
//! Every captured transaction must pass `verRctSemanticsSimple2` as ported in
//! `zephyr_crypto::ringct`: the aggregate Bulletproof+ verifies against
//! `outPk`, and the commitment balance `Zi` is the identity. For the three
//! captured conversions the exchange rate is pinned by the protocol itself:
//! `Zi` can only vanish when `amount_minted * COIN == amount_burnt * rate`,
//! so the rate is recovered exactly from the prefix and then the
//! `maskSums` burnt-mask and scaled balance equations are checked.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use zephyr_crypto::ringct::{
    rct_message, tx_asset_flow, tx_asset_types, verify_semantics, RctError, TxAssetFlow,
};
use zephyr_primitives::{Transaction, COIN};

#[derive(Debug, Deserialize)]
struct TransactionVector {
    tx_hash: String,
    as_hex: String,
    kind: String,
}

#[derive(Debug, Deserialize)]
struct TransactionsFile {
    transactions: Vec<TransactionVector>,
}

fn load() -> Vec<(TransactionVector, Transaction)> {
    let dir = std::env::var("ZEPHYR_VECTORS_DIR").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"),
        PathBuf::from,
    );
    let bytes = std::fs::read(dir.join("devnet_txs.json")).expect("vectors");
    let file: TransactionsFile = serde_json::from_slice(&bytes).expect("json");
    file.transactions
        .into_iter()
        .map(|vector| {
            let blob = zephyr_crypto::from_hex(&vector.as_hex).expect("hex");
            let tx = Transaction::from_bytes(&blob).expect("decode");
            (vector, tx)
        })
        .collect()
}

fn pinned_rate(tx: &Transaction) -> u64 {
    let numerator = u128::from(tx.prefix.amount_minted) * u128::from(COIN);
    let burnt = u128::from(tx.prefix.amount_burnt);
    assert_eq!(numerator % burnt, 0, "C++ conversions are exact");
    u64::try_from(numerator / burnt).expect("rate fits u64")
}

#[test]
fn cxx_transactions_pass_zephyr_semantics() {
    let mut conversions = 0;
    for (vector, tx) in load() {
        let rct = tx.rct().expect("typed rct");
        let (source, destination) = tx_asset_types(&tx).expect("asset types");
        let flow = tx_asset_flow(&source, &destination).expect("flow");
        let rate = match flow {
            TxAssetFlow::Transfer(_) => None,
            TxAssetFlow::Conversion(..) => {
                conversions += 1;
                assert!(vector.kind.starts_with("conversion"));
                // Every C++ conversion rate is quantised to 10^4.
                let rate = pinned_rate(&tx);
                assert_eq!(rate % 10_000, 0);
                Some(rate)
            }
        };
        verify_semantics(&tx, &rct, rate)
            .unwrap_or_else(|error| panic!("{}: {error}", vector.tx_hash));
        rct_message(&tx, &rct).expect("message hash");
    }
    assert_eq!(conversions, 3);
}

#[test]
fn tampering_is_detected() {
    let all = load();
    let (_, conversion) = all
        .iter()
        .find(|(vector, _)| vector.kind.starts_with("conversion"))
        .expect("a conversion");
    let rate = pinned_rate(conversion);
    let rct = conversion.rct().unwrap();

    // Wrong rate breaks the mint check.
    assert_eq!(
        verify_semantics(conversion, &rct, Some(rate + 10_000)),
        Err(RctError::MintMismatch)
    );
    assert_eq!(
        verify_semantics(conversion, &rct, None),
        Err(RctError::MissingRate)
    );

    // A flipped maskSums scalar breaks the burnt mask equation.
    let mut bad = rct.clone();
    bad.base.mask_sums.as_mut().unwrap()[1][0] ^= 1;
    assert_eq!(
        verify_semantics(conversion, &bad, Some(rate)),
        Err(RctError::BurntMask)
    );

    // A changed fee breaks the balance.
    let (_, transfer) = all
        .iter()
        .find(|(vector, _)| vector.kind.starts_with("standard"))
        .unwrap();
    let mut bad = transfer.rct().unwrap();
    bad.base.fee += 1;
    assert_eq!(
        verify_semantics(transfer, &bad, None),
        Err(RctError::Balance)
    );

    // A swapped output commitment breaks the range proof or the balance.
    let mut bad = transfer.rct().unwrap();
    bad.base.out_pk.swap(0, 1);
    assert!(verify_semantics(transfer, &bad, None).is_err());
}
