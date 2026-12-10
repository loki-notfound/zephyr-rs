//! Regression for Mainnet block 289260 (`major_version` 3).
//!
//! Transaction `b17ef3d2...b2ed` is the first Mainnet transaction whose
//! aggregate Bulletproof+ does not verify. C++ `zephyrd` accepted it because
//! `verRctSemanticsSimple`, the verifier used before `HF_VERSION_V6`, reads
//! its range proofs from `rv.p.bulletproofs` (always empty for
//! `RCTTypeBulletproofPlus`) and never calls `verBulletproofPlus`. Only
//! `verRctSemanticsZeph` (`HF_VERSION_V6` and later) verifies the proof.
//!
//! `verify_semantics_for_fork` must reproduce exactly that: below V6 the
//! shape, asset flow, and commitment balance are enforced but the range proof
//! equation is not; from V6, and in the strict `verify_semantics` used by
//! wallets, an invalid or mutated proof is rejected.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use zephyr_crypto::ringct::{verify_semantics, verify_semantics_for_fork, RctError};
use zephyr_primitives::rct::{RctSig, RctSigPrunable};
use zephyr_primitives::{
    Transaction, HF_VERSION_DJED, HF_VERSION_PR_UPDATE, HF_VERSION_V11, HF_VERSION_V5,
    HF_VERSION_V6,
};

/// `as_hex` of the transaction as served by a C++ Mainnet `zephyrd`.
const TX_HEX: &str = include_str!("data/mainnet_tx_b17ef3d2.hex");
const TX_HASH: &str = "b17ef3d2e65ab980c8bd6cbe3210a8b3c9e417fb9621209380f7c1f756fcb2ed";

fn mainnet_tx() -> (Transaction, RctSig) {
    let blob = zephyr_crypto::from_hex(TX_HEX.trim()).expect("hex");
    let tx = Transaction::from_bytes(&blob).expect("decode");
    assert_eq!(zephyr_crypto::to_hex(&tx.hash()), TX_HASH);
    let rct = tx.rct().expect("typed rct");
    (tx, rct)
}

fn proof_mut(rct: &mut RctSig) -> &mut zephyr_primitives::rct::BulletproofPlus {
    let RctSigPrunable::BulletproofPlus {
        bulletproofs_plus, ..
    } = &mut rct.prunable
    else {
        panic!("Bulletproof+ prunable section");
    };
    &mut bulletproofs_plus[0]
}

#[test]
fn mainnet_289260_transaction_passes_pre_v6_semantics() {
    let (tx, rct) = mainnet_tx();
    for hf_version in [HF_VERSION_DJED, HF_VERSION_PR_UPDATE, HF_VERSION_V5] {
        verify_semantics_for_fork(&tx, &rct, None, hf_version)
            .unwrap_or_else(|error| panic!("hard fork {hf_version}: {error}"));
    }
}

#[test]
fn mainnet_289260_range_proof_is_rejected_from_v6_and_by_strict_callers() {
    let (tx, rct) = mainnet_tx();
    for hf_version in [HF_VERSION_V6, HF_VERSION_V11, u8::MAX] {
        assert_eq!(
            verify_semantics_for_fork(&tx, &rct, None, hf_version),
            Err(RctError::RangeProof),
            "hard fork {hf_version}"
        );
    }
    assert_eq!(verify_semantics(&tx, &rct, None), Err(RctError::RangeProof));
}

#[test]
fn pre_v6_still_enforces_the_commitment_balance() {
    let (tx, original) = mainnet_tx();

    // Replace an output commitment with the other (still a valid point).
    let mut rct = original.clone();
    rct.base.out_pk[0] = rct.base.out_pk[1];
    assert_eq!(
        verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED),
        Err(RctError::Balance)
    );

    // Flip one bit of an output commitment: off curve or unbalanced.
    for byte in [0, 13, 31] {
        let mut rct = original.clone();
        rct.base.out_pk[1][byte] ^= 1;
        assert!(verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED).is_err());
    }

    // Flip one bit of the pseudo output commitment.
    let mut rct = original.clone();
    let RctSigPrunable::BulletproofPlus { pseudo_outs, .. } = &mut rct.prunable else {
        panic!("Bulletproof+ prunable section");
    };
    pseudo_outs[0][7] ^= 1;
    assert!(verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED).is_err());

    // A changed fee breaks the balance.
    let mut rct = original;
    rct.base.fee += 1;
    assert_eq!(
        verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED),
        Err(RctError::Balance)
    );
}

#[test]
fn pre_v6_still_enforces_the_proof_shape() {
    // n_bulletproof_plus_amounts: two outputs need exactly seven rounds.
    let (tx, original) = mainnet_tx();
    assert_eq!(original.base.out_pk.len(), 2);

    // Six rounds cover one output only.
    let mut rct = original.clone();
    let proof = proof_mut(&mut rct);
    proof.l.pop();
    proof.r.pop();
    assert_eq!(
        verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED),
        Err(RctError::RangeProof)
    );

    // Eight rounds are padded for up to four outputs ("Invalid bulletproof V/L").
    let mut rct = original.clone();
    let proof = proof_mut(&mut rct);
    proof.l.push(proof.l[0]);
    proof.r.push(proof.r[0]);
    assert_eq!(
        verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED),
        Err(RctError::RangeProof)
    );

    // Mismatched L and R.
    let mut rct = original;
    let proof = proof_mut(&mut rct);
    proof.l.pop();
    assert_eq!(
        verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_DJED),
        Err(RctError::RangeProof)
    );
}

#[derive(Debug, Deserialize)]
struct TransactionVector {
    as_hex: String,
    kind: String,
}

#[derive(Debug, Deserialize)]
struct TransactionsFile {
    transactions: Vec<TransactionVector>,
}

/// A transfer built by C++ `wallet2` with a valid range proof.
fn valid_transfer() -> (Transaction, RctSig) {
    let dir = std::env::var("ZEPHYR_VECTORS_DIR").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors"),
        PathBuf::from,
    );
    let bytes = std::fs::read(dir.join("devnet_txs.json")).expect("vectors");
    let file: TransactionsFile = serde_json::from_slice(&bytes).expect("json");
    let vector = file
        .transactions
        .iter()
        .find(|vector| vector.kind.starts_with("standard"))
        .expect("standard transfer");
    let blob = zephyr_crypto::from_hex(&vector.as_hex).expect("hex");
    let tx = Transaction::from_bytes(&blob).expect("decode");
    let rct = tx.rct().expect("typed rct");
    (tx, rct)
}

#[test]
fn mutated_range_proof_fails_closed_from_v6() {
    let (tx, original) = valid_transfer();
    verify_semantics(&tx, &original, None).expect("valid proof");
    verify_semantics_for_fork(&tx, &original, None, HF_VERSION_V6).expect("valid proof at V6");

    let mutations: [fn(&mut zephyr_primitives::rct::BulletproofPlus); 6] = [
        |proof| proof.a[0] ^= 1,
        |proof| proof.a1[5] ^= 1,
        |proof| proof.b[31] ^= 1,
        |proof| proof.r1[0] ^= 1,
        |proof| proof.d1[3] ^= 1,
        |proof| proof.l[2][9] ^= 1,
    ];
    for (index, mutate) in mutations.iter().enumerate() {
        let mut rct = original.clone();
        mutate(proof_mut(&mut rct));
        for hf_version in [HF_VERSION_V6, HF_VERSION_V11] {
            assert_eq!(
                verify_semantics_for_fork(&tx, &rct, None, hf_version),
                Err(RctError::RangeProof),
                "mutation {index} at hard fork {hf_version}"
            );
        }
        assert_eq!(
            verify_semantics(&tx, &rct, None),
            Err(RctError::RangeProof),
            "mutation {index}"
        );
        // The historical verifier does not look at the proof equation.
        verify_semantics_for_fork(&tx, &rct, None, HF_VERSION_V5)
            .unwrap_or_else(|error| panic!("mutation {index} before V6: {error}"));
    }
}
