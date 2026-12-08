//! Transaction key proofs, matching `wallet2::check_tx_key_helper`.

use std::collections::BTreeMap;

use zephyr_crypto::pedersen::CommitmentOpening;
use zephyr_crypto::{
    decode_ecdh_v2, derivation_to_secret_key, derive_public_key, derive_view_tag, key_derivation,
    Address, KeyDerivation, PublicKey, SecretKey,
};
use zephyr_primitives::types::{Transaction, TxOutTarget};

use crate::WalletError;

/// For each output sent to `address` with transaction key `tx_key` (and the
/// per-output `additional_tx_keys`), sum the decoded amounts per raw asset
/// type string. Amounts whose commitment does not open are counted as zero,
/// exactly like the C++.
pub fn check_tx_key(
    tx: &Transaction,
    tx_key: &SecretKey,
    additional_tx_keys: &[SecretKey],
    address: &Address,
) -> Result<BTreeMap<String, u64>, WalletError> {
    let derivation = key_derivation(&address.view, tx_key).map_err(WalletError::from)?;
    let additional: Vec<KeyDerivation> = additional_tx_keys
        .iter()
        .map(|key| key_derivation(&address.view, key))
        .collect::<Result<_, _>>()
        .map_err(WalletError::from)?;
    let rct = if tx.prefix.version >= 2 && tx.rct_type().unwrap_or(0) != 0 {
        Some(
            tx.rct()
                .map_err(|error| WalletError::TxBuilder(format!("rct decode: {error:?}")))?,
        )
    } else {
        None
    };
    let mut received = BTreeMap::new();
    for (index, output) in tx.prefix.vout.iter().enumerate() {
        let TxOutTarget::TaggedKey {
            key,
            asset_type,
            view_tag,
        } = &output.target
        else {
            continue;
        };
        let output_index = index as u64;
        let key = PublicKey(*key);
        // is_out_to_acc: the main derivation first, then the additional one.
        let found = [Some(derivation), additional.get(index).copied()]
            .into_iter()
            .flatten()
            .find(|candidate| {
                derive_view_tag(candidate, output_index).0 == *view_tag
                    && derive_public_key(candidate, output_index, &address.spend)
                        .is_ok_and(|derived| derived == key)
            });
        let Some(found) = found else {
            continue;
        };
        let amount = match &rct {
            None => output.amount,
            Some(rct) => {
                let ecdh = rct
                    .base
                    .ecdh_info
                    .get(index)
                    .ok_or(WalletError::TxBuilder("missing ecdh info".to_owned()))?;
                let mut masked = [0_u8; 8];
                masked.copy_from_slice(&ecdh.amount[..8]);
                let decoded =
                    decode_ecdh_v2(masked, &derivation_to_secret_key(&found, output_index));
                let commitment = CommitmentOpening::new(decoded.mask, decoded.amount).commitment();
                if rct.base.out_pk.get(index) == Some(&commitment.0) {
                    decoded.amount
                } else {
                    0
                }
            }
        };
        let asset = String::from_utf8_lossy(asset_type).into_owned();
        let entry = received.entry(asset).or_insert(0_u64);
        *entry = entry.saturating_add(amount);
    }
    Ok(received)
}
