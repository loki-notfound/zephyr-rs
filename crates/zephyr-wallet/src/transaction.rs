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
    /// Plaintext amount. Only trusted for miner transaction outputs.
    pub amount: u64,
    /// RingCT v2 encrypted amount, when present.
    pub rct_amount: Option<[u8; 8]>,
    /// The output's Pedersen commitment `outPk[index]`. A RingCT amount is
    /// credited only when `mask * G + amount * H` equals this commitment.
    pub out_pk: Option<PublicKey>,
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
    ///
    /// Plaintext amounts are only carried for the miner transaction, which is
    /// the only place `wallet2` reads `vout[i].amount`. Any other transaction
    /// must be RingCT v2: a non-coinbase transaction with `RCTTypeNull` (or
    /// version 1) is rejected instead of trusting its cleartext amounts.
    ///
    /// Outputs whose asset tag is not a current asset are skipped rather than
    /// failing the whole transaction, so one odd output cannot hide the rest.
    pub fn from_transaction(tx: &Transaction) -> Result<Self, WalletError> {
        let (tx_public_key, additional_tx_public_keys) = transaction_public_keys(&tx.prefix.extra)?;
        let coinbase = tx.is_coinbase();
        let encrypted = if coinbase {
            vec![None; tx.prefix.vout.len()]
        } else {
            rct_v2_amounts(tx)?
        };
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
            let Some(asset) = decode_asset(asset_type) else {
                continue;
            };
            let (rct_amount, out_pk) = encrypted[index].map_or((None, None), |(amount, out_pk)| {
                (Some(amount), Some(PublicKey(out_pk)))
            });
            outputs.push(ScannableOutput {
                asset,
                index: index as u64,
                key: PublicKey(*key),
                view_tag: ViewTag(*view_tag),
                amount: if coinbase { output.amount } else { 0 },
                rct_amount,
                out_pk,
            });
        }
        Ok(Self {
            hash: Hash(tx.hash()),
            tx_public_key,
            additional_tx_public_keys,
            outputs,
            coinbase,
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

/// `TX_EXTRA_PADDING_MAX_COUNT`.
const TX_EXTRA_PADDING_MAX_COUNT: usize = 255;
/// `TX_EXTRA_TAG_PADDING`.
const TX_EXTRA_TAG_PADDING: u8 = 0x00;
/// `TX_EXTRA_TAG_PUBKEY`.
const TX_EXTRA_TAG_PUBKEY: u8 = 0x01;
/// `TX_EXTRA_NONCE`.
const TX_EXTRA_NONCE: u8 = 0x02;
/// `TX_EXTRA_MERGE_MINING_TAG`.
const TX_EXTRA_MERGE_MINING_TAG: u8 = 0x03;
/// `TX_EXTRA_TAG_ADDITIONAL_PUBKEYS`.
const TX_EXTRA_TAG_ADDITIONAL_PUBKEYS: u8 = 0x04;
/// `TX_EXTRA_MYSTERIOUS_MINERGATE_TAG`.
const TX_EXTRA_MYSTERIOUS_MINERGATE_TAG: u8 = 0xde;

/// Find the primary and additional transaction public keys in an extra field.
///
/// This follows `parse_tx_extra` as `wallet2` uses it: fields are read in
/// order and parsing stops at the first field that cannot be decoded (an
/// unknown tag, a truncated field, trailing garbage). Everything parsed up
/// to that point is kept ("extra may only be partially parsed, it's OK if
/// tx_extra_fields contains public key"). Only a missing public key is an
/// error, which callers treat as "this transaction pays us nothing".
fn transaction_public_keys(extra: &[u8]) -> Result<(PublicKey, Vec<PublicKey>), WalletError> {
    let mut reader = Reader::new(extra);
    let mut primary = None;
    let mut additional = Vec::new();
    while reader.remaining() > 0 {
        let parsed: Result<(), zephyr_primitives::CodecError> = (|| {
            match reader.read_u8()? {
                // tx_extra_padding: zero bytes up to the end of extra, at
                // most TX_EXTRA_PADDING_MAX_COUNT including the tag.
                TX_EXTRA_TAG_PADDING => {
                    let rest = reader.read_bytes(reader.remaining())?;
                    if rest.len() >= TX_EXTRA_PADDING_MAX_COUNT || rest.iter().any(|b| *b != 0) {
                        return Err(zephyr_primitives::CodecError::LengthOverflow);
                    }
                }
                TX_EXTRA_TAG_PUBKEY => {
                    let key = PublicKey(reader.read_array::<32>()?);
                    if primary.is_none() {
                        primary = Some(key);
                    }
                }
                // Nonce and minergate fields are length-prefixed strings.
                // tx_extra_merge_mining_tag is serialized as a string too: a
                // varint length followed by `varint depth || merkle_root`.
                TX_EXTRA_NONCE | TX_EXTRA_MYSTERIOUS_MINERGATE_TAG | TX_EXTRA_MERGE_MINING_TAG => {
                    reader.read_var_bytes()?;
                }
                TX_EXTRA_TAG_ADDITIONAL_PUBKEYS => {
                    let count = reader.read_varint()?;
                    let mut keys = Vec::new();
                    for _ in 0..count {
                        keys.push(PublicKey(reader.read_array::<32>()?));
                    }
                    additional = keys;
                }
                _ => return Err(zephyr_primitives::CodecError::LengthOverflow),
            }
            Ok(())
        })();
        if parsed.is_err() {
            break;
        }
    }
    primary
        .map(|key| (key, additional))
        .ok_or(WalletError::MissingTxPublicKey)
}

/// Extract RingCT v2 encrypted amounts and their `outPk` commitments for a
/// non-coinbase transaction. A version 1 or `RCTTypeNull` transaction has no
/// amounts the wallet may trust, and unsupported legacy RingCT types are
/// rejected rather than being decrypted with the wrong algorithm.
/// One output's encrypted amount and `outPk` commitment.
type RctAmount = ([u8; 8], [u8; 32]);

fn rct_v2_amounts(tx: &Transaction) -> Result<Vec<Option<RctAmount>>, WalletError> {
    let count = tx.prefix.vout.len();
    if tx.prefix.version == 1 || tx.rct_base.first() == Some(&rct_type::NULL) {
        return Err(WalletError::InvalidRct);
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
    let mut amounts = Vec::with_capacity(zephyr_primitives::types::prealloc(count));
    for _ in 0..count {
        amounts.push(reader.read_array::<8>()?);
    }
    let mut out = Vec::with_capacity(amounts.len());
    for amount in amounts {
        out.push(Some((amount, reader.read_array::<32>()?)));
    }
    Ok(out)
}
