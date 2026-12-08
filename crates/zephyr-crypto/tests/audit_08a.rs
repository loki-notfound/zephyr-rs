//! Prompt 08a regressions for `zephyr-crypto`: Bulletproof+ proof count,
//! `maskSums` C++ parity, subaddress `(0, 0)`, point validation on address
//! decode, and secret handling of key derivations.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use zephyr_crypto::ringct::{
    tx_asset_flow, tx_asset_types, verify_semantics, RctError, TxAssetFlow,
};
use zephyr_crypto::{
    check_key, from_hex, key_derivation, public_key_from_secret, subaddress_public_keys, Address,
    AddressKind, CryptoError, KeyDerivation, PublicKey, SecretKey,
};
use zephyr_primitives::rct::RctSigPrunable;
use zephyr_primitives::{Network, Transaction, Writer, COIN};

#[derive(Deserialize)]
struct TransactionVector {
    as_hex: String,
}

#[derive(Deserialize)]
struct TransactionsFile {
    transactions: Vec<TransactionVector>,
}

fn golden() -> Vec<Transaction> {
    let dir = std::env::var("ZEPHYR_VECTORS_DIR").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"),
        PathBuf::from,
    );
    let bytes = std::fs::read(dir.join("devnet_txs.json")).expect("vectors");
    let file: TransactionsFile = serde_json::from_slice(&bytes).expect("json");
    file.transactions
        .iter()
        .map(|vector| Transaction::from_bytes(&from_hex(&vector.as_hex).unwrap()).unwrap())
        .collect()
}

fn rate(tx: &Transaction) -> Option<u64> {
    let (source, destination) = tx_asset_types(tx).unwrap();
    match tx_asset_flow(&source, &destination).unwrap() {
        TxAssetFlow::Transfer(_) => None,
        TxAssetFlow::Conversion(..) => Some(
            u64::try_from(
                u128::from(tx.prefix.amount_minted) * u128::from(COIN)
                    / u128::from(tx.prefix.amount_burnt),
            )
            .unwrap(),
        ),
    }
}

fn secret(seed: u8) -> SecretKey {
    let mut bytes = [seed; 32];
    bytes[31] = 0;
    SecretKey::from_bytes(bytes).unwrap()
}

/// `ZEPH-RS-08` / `ZR-10`: C++ `expand_transaction_1` requires exactly one
/// aggregate Bulletproof+. An empty proof list (which used to skip range
/// proofs entirely) and a two-proof list are rejected by the verifier, and a
/// two-proof wire encoding is rejected by the typed decoder. Every golden
/// C++ transaction still verifies.
#[test]
fn zeph_rs_08_bulletproof_plus_count_is_exactly_one() {
    let transactions = golden();
    assert_eq!(transactions.len(), 50);
    for tx in &transactions {
        let rct = tx.rct().expect("golden rct decodes");
        let rate = rate(tx);
        verify_semantics(tx, &rct, rate).expect("golden transaction verifies");

        let RctSigPrunable::BulletproofPlus {
            bulletproofs_plus,
            clsags,
            pseudo_outs,
        } = &rct.prunable
        else {
            panic!("golden transactions are type 6");
        };
        assert_eq!(bulletproofs_plus.len(), 1);

        let mut empty = rct.clone();
        empty.prunable = RctSigPrunable::BulletproofPlus {
            bulletproofs_plus: Vec::new(),
            clsags: clsags.clone(),
            pseudo_outs: pseudo_outs.clone(),
        };
        assert!(matches!(
            verify_semantics(tx, &empty, rate),
            Err(RctError::Shape(_))
        ));

        let mut doubled = rct.clone();
        doubled.prunable = RctSigPrunable::BulletproofPlus {
            bulletproofs_plus: vec![bulletproofs_plus[0].clone(), bulletproofs_plus[0].clone()],
            clsags: clsags.clone(),
            pseudo_outs: pseudo_outs.clone(),
        };
        assert!(matches!(
            verify_semantics(tx, &doubled, rate),
            Err(RctError::Shape(_))
        ));

        // The same two-proof shape on the wire: count 2, the proof twice.
        let mut proof = Writer::new();
        bulletproofs_plus[0].write(&mut proof).unwrap();
        let proof = proof.as_slice();
        assert_eq!(tx.rct_prunable[0], 1);
        assert_eq!(&tx.rct_prunable[1..=proof.len()], proof);
        let mut wire = tx.clone();
        let mut prunable = vec![2_u8];
        prunable.extend_from_slice(proof);
        prunable.extend_from_slice(&tx.rct_prunable[1..]);
        wire.rct_prunable = prunable;
        assert!(wire.rct().is_err(), "two proofs must not decode");
    }
}

/// `maskSums` C++ parity. The audit asked for non-canonical `maskSums`
/// scalars to be rejected, but C++ never `sc_check`s them: `genC` feeds them
/// to `ge_double_scalarmult_base_vartime`, which computes `a * G` for the
/// full 256-bit value, i.e. `(a mod l) * G`. Rejecting them would make Rust
/// refuse transactions C++ accepts, so the verifier keeps reducing them.
#[test]
fn mask_sums_keep_cxx_reduction_semantics() {
    // l = 2^252 + 27742317777372353535851937790883648493, little endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    fn add_l(value: [u8; 32]) -> [u8; 32] {
        let mut out = [0_u8; 32];
        let mut carry = 0_u16;
        for index in 0..32 {
            let sum = u16::from(value[index]) + u16::from(L[index]) + carry;
            out[index] = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        out
    }
    let mut checked = 0;
    for tx in golden() {
        let Some(rate) = rate(&tx) else {
            continue;
        };
        let mut rct = tx.rct().unwrap();
        let sums = rct.base.mask_sums.unwrap();
        rct.base.mask_sums = Some([add_l(sums[0]), add_l(sums[1])]);
        verify_semantics(&tx, &rct, Some(rate)).expect("a + l opens like a, as in C++");
        // A genuinely different mask still fails.
        let mut wrong = sums;
        wrong[1][0] ^= 1;
        rct.base.mask_sums = Some(wrong);
        assert!(verify_semantics(&tx, &rct, Some(rate)).is_err());
        checked += 1;
    }
    assert_eq!(checked, 3);
}

/// `ZEPH-RS-18`: index `(0, 0)` is the primary address, exactly like the C++
/// `index.is_zero()` branch of `get_subaddress`; other indexes are tweaked.
#[test]
fn zeph_rs_18_subaddress_zero_zero_is_the_primary_address() {
    let spend_secret = secret(3);
    let view_secret = secret(4);
    let spend = public_key_from_secret(&spend_secret);
    let (d, c) = subaddress_public_keys(&spend, &view_secret, 0, 0).unwrap();
    assert_eq!(d, spend);
    assert_eq!(c, public_key_from_secret(&view_secret));
    let (d1, _) = subaddress_public_keys(&spend, &view_secret, 0, 1).unwrap();
    let (d2, _) = subaddress_public_keys(&spend, &view_secret, 1, 0).unwrap();
    assert_ne!(d1, spend);
    assert_ne!(d2, spend);
    assert_ne!(d1, d2);
}

/// A byte string that is not a curve point.
fn non_point() -> PublicKey {
    (0_u8..=255)
        .map(|byte| {
            let mut bytes = [0_u8; 32];
            bytes[0] = byte;
            bytes[1] = 0x5a;
            PublicKey(bytes)
        })
        .find(|key| PublicKey::from_bytes(key.0).is_err())
        .expect("some y has no x")
}

/// `ZEPH-RS-18`: an invalid spend public key is an error, never silently the
/// identity point (which yields subaddresses spendable with the view key).
#[test]
fn zeph_rs_18_invalid_spend_key_has_no_identity_fallback() {
    let bad = non_point();
    assert_eq!(
        subaddress_public_keys(&bad, &secret(4), 0, 1),
        Err(CryptoError::InvalidPoint)
    );
    assert_eq!(
        subaddress_public_keys(&bad, &secret(4), 0, 0),
        Err(CryptoError::InvalidPoint)
    );
}

/// `ZEPH-RS-18` / `ZR-28`: `Address::decode` applies `check_key` to both keys
/// like `get_account_address_from_str`, including the canonical-encoding
/// rule of Monero's `ge_frombytes_vartime` (`y` reduced mod `p`, no negative
/// zero `x`).
#[test]
fn zeph_rs_18_address_decode_runs_check_key() {
    let good = Address {
        network: Network::Mainnet,
        kind: AddressKind::Standard,
        spend: public_key_from_secret(&secret(5)),
        view: public_key_from_secret(&secret(6)),
        payment_id: None,
    };
    assert_eq!(Address::decode(&good.encode()).unwrap(), good);

    let mut bad_spend = good;
    bad_spend.spend = non_point();
    assert_eq!(
        Address::decode(&bad_spend.encode()),
        Err(CryptoError::InvalidPoint)
    );
    let mut bad_view = good;
    bad_view.view = non_point();
    assert_eq!(
        Address::decode(&bad_view.encode()),
        Err(CryptoError::InvalidPoint)
    );

    // y = p + 1 encodes the point with y = 1 (the identity) non-canonically:
    // Dalek decompresses it, Monero's ge_frombytes_vartime refuses it.
    let mut non_canonical = [0xff_u8; 32];
    non_canonical[0] = 0xee;
    non_canonical[31] = 0x7f;
    let key = PublicKey(non_canonical);
    assert!(PublicKey::from_bytes(non_canonical).is_ok());
    assert!(!check_key(&key));
    let mut bad = good;
    bad.view = key;
    assert_eq!(
        Address::decode(&bad.encode()),
        Err(CryptoError::InvalidPoint)
    );

    // Negative zero x: the identity with the sign bit set.
    let mut negative_zero = [0_u8; 32];
    negative_zero[0] = 1;
    negative_zero[31] = 0x80;
    assert!(!check_key(&PublicKey(negative_zero)));
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    assert!(check_key(&PublicKey(identity)));
}

/// `ZEPH-RS-24`: key derivations are ECDH secrets. `Debug` redacts them and
/// equality still compares contents.
#[test]
fn zeph_rs_24_key_derivations_are_redacted() {
    let derivation =
        key_derivation(&public_key_from_secret(&secret(7)), &secret(8)).expect("valid point");
    let printed = format!("{derivation:?}");
    assert_eq!(printed, "KeyDerivation(<redacted>)");
    let copy = derivation.clone();
    assert_eq!(copy, derivation);
    assert_ne!(KeyDerivation([0; 32]), derivation);
    assert_eq!(format!("{:?}", secret(1)), "SecretKey(<redacted>)");
    assert_eq!(secret(1), secret(1));
    assert_ne!(secret(1), secret(2));
}
