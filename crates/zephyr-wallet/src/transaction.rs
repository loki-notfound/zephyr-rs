//! Conversion from primitive transactions into scanner candidates.

use serde::{Deserialize, Serialize};
use zephyr_crypto::{Hash, PublicKey, SecretKey, ViewTag};
use zephyr_primitives::types::{decode_asset, rct_type, Transaction, TxOutTarget};
use zephyr_primitives::{Asset, Reader};

use crate::{AddressKind, WalletError};

/// An output candidate presented to the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScannableOutput {
    /// Asset carried by the output.
    pub asset: Asset,
    /// Output index inside the transaction.
    pub index: u64,
    /// One-time output public key.
    pub key: PublicKey,
    /// View tag carried by the output.
    pub view_tag: ViewTag,
    /// Plaintext amount for non-RingCT outputs.
    pub amount: u64,
    /// RingCT v2 encrypted amount, when present.
    pub rct_amount: Option<[u8; 8]>,
}

/// A transaction candidate presented to the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannableTransaction {
    /// Transaction hash.
    pub hash: Hash,
    /// Transaction public key.
    pub tx_public_key: PublicKey,
    /// Additional transaction public keys used for multi-destination outputs.
    pub additional_tx_public_keys: Vec<PublicKey>,
    /// Outputs to test.
    pub outputs: Vec<ScannableOutput>,
    /// True for the block's miner transaction.
    pub coinbase: bool,
    /// Additional height or timestamp lock carried by the transaction.
    pub unlock_time: u64,
}

impl ScannableTransaction {
    /// Extract the public key, tagged outputs, and RingCT v2 amounts from a
    /// primitive transaction. Legacy script targets are ignored, matching the
    /// scanner's Zephyr tagged-key-only ownership model.
    pub fn from_transaction(tx: &Transaction) -> Result<Self, WalletError> {
        let (tx_public_key, additional_tx_public_keys) = transaction_public_keys(&tx.prefix.extra)?;
        let encrypted = rct_v2_amounts(tx)?;
        let mut outputs = Vec::with_capacity(tx.prefix.vout.len());
        for (index, output) in tx.prefix.vout.iter().enumerate() {
            let TxOutTarget::TaggedKey {
                key,
                asset_type,
                view_tag,
            } = &output.target
            else {
                continue;
            };
            let asset = decode_asset(asset_type).ok_or(WalletError::UnknownAsset)?;
            outputs.push(ScannableOutput {
                asset,
                index: index as u64,
                key: PublicKey(*key),
                view_tag: ViewTag(*view_tag),
                amount: output.amount,
                rct_amount: encrypted[index],
            });
        }
        Ok(Self {
            hash: Hash(tx.hash()),
            tx_public_key,
            additional_tx_public_keys,
            outputs,
            coinbase: tx.is_coinbase(),
            unlock_time: tx.prefix.unlock_time,
        })
    }
}

/// The result of a successful scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedOutput {
    /// Transaction hash.
    pub tx_hash: Hash,
    /// Output index inside the transaction.
    pub output_index: u64,
    /// Asset carried by the output.
    pub asset: Asset,
    /// Decrypted amount in atomic units.
    pub amount: u64,
    /// Output public key.
    pub public_key: PublicKey,
    /// Key derivation used to detect the output.
    pub derivation: zephyr_crypto::KeyDerivation,
    /// Subaddress that owns the output. `None` means the primary address.
    pub subaddress: Option<(u32, u32)>,
    /// Height at which the output was observed.
    pub height: u64,
    /// Key image once known. View-only scans leave this empty.
    pub key_image: Option<zephyr_crypto::KeyImage>,
    /// Whether the output came from the miner transaction.
    pub coinbase: bool,
    /// Additional height or timestamp lock carried by the transaction.
    pub unlock_time: u64,
    /// Global RingCT output index used in input key offsets.
    pub global_output_index: u64,
    /// Asset-specific RingCT output index used by decoy selection.
    pub asset_output_index: u64,
    /// Decrypted Pedersen commitment mask.
    pub mask: SecretKey,
}

impl OwnedOutput {
    /// Decrypted amount in atomic units.
    #[must_use]
    pub const fn amount(&self) -> u64 {
        self.amount
    }

    /// Address kind inferred from the subaddress tuple.
    #[must_use]
    pub const fn address_kind(&self) -> AddressKind {
        if self.subaddress.is_some() {
            AddressKind::Subaddress
        } else {
            AddressKind::Standard
        }
    }

    /// Attach daemon supplied global and asset-specific output indices.
    pub fn set_output_indices(&mut self, global: u64, asset_specific: u64) {
        self.global_output_index = global;
        self.asset_output_index = asset_specific;
    }
}

/// Find the primary and additional transaction public keys in an extra field.
fn transaction_public_keys(extra: &[u8]) -> Result<(PublicKey, Vec<PublicKey>), WalletError> {
    let mut reader = Reader::new(extra);
    let mut primary = None;
    let mut additional = Vec::new();
    while reader.remaining() > 0 {
        match reader.read_u8()? {
            0x00 => {}
            0x01 => {
                let key = PublicKey(reader.read_array::<32>()?);
                if primary.is_none() {
                    primary = Some(key);
                }
            }
            0x02 | 0xde => {
                reader.read_var_bytes()?;
            }
            0x03 => {
                reader.read_varint()?;
                reader.read_array::<32>()?;
            }
            0x04 => {
                let count = reader.read_varint()?;
                for _ in 0..count {
                    additional.push(PublicKey(reader.read_array::<32>()?));
                }
            }
            _ => return Err(WalletError::InvalidTxExtra),
        }
    }
    primary
        .map(|key| (key, additional))
        .ok_or(WalletError::MissingTxPublicKey)
}

/// Extract RingCT v2 encrypted amounts. Non-RingCT transactions return `None`
/// for every output, and unsupported legacy RingCT types are rejected rather
/// than being decrypted with the wrong algorithm.
fn rct_v2_amounts(tx: &Transaction) -> Result<Vec<Option<[u8; 8]>>, WalletError> {
    let count = tx.prefix.vout.len();
    if tx.prefix.version == 1 || tx.rct_base.first() == Some(&rct_type::NULL) {
        return Ok(vec![None; count]);
    }
    let kind = tx
        .rct_base
        .first()
        .copied()
        .ok_or(WalletError::InvalidRct)?;
    if !matches!(
        kind,
        rct_type::BULLETPROOF2 | rct_type::CLSAG | rct_type::BULLETPROOF_PLUS
    ) {
        return Err(WalletError::UnsupportedRctType(kind));
    }

    let mut reader = Reader::new(&tx.rct_base[1..]);
    reader.read_varint()?;
    let mut amounts = Vec::with_capacity(count);
    for _ in 0..count {
        amounts.push(Some(reader.read_array::<8>()?));
    }
    for _ in 0..count {
        reader.read_array::<32>()?;
    }
    Ok(amounts)
}
