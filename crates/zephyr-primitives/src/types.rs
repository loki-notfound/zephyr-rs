//! Byte-exact wire structures for blocks and transactions.
//!
//! Every type in this module mirrors a `BEGIN_SERIALIZE_OBJECT()` /
//! `BEGIN_SERIALIZE()` block in `../reference/zephyr/src/cryptonote_basic/cryptonote_basic.h`.
//! The binary archive writes no object headers or variant markers beyond the
//! single tag byte used for the input and output `boost::variant` types, so a
//! decoded value re-encodes to exactly the bytes it was decoded from.
//!
//! Asset type identifiers are kept as raw bytes on the wire because the C++
//! reference stores them as a plain `std::string`; re-encoding must reproduce
//! those bytes verbatim. The typed view is [`crate::asset::Asset`].

use alloc::vec::Vec;

use crate::asset::Asset;
use crate::codec::{CodecError, Reader, Writer};
use crate::hardforks::{HF_VERSION_DJED, HF_VERSION_PR_UPDATE, HF_VERSION_V6};
use crate::hash::{cn_fast_hash, hash_three, tree_hash, Hash, NULL_HASH};
use crate::rct::RctSig;

/// RingCT type constants, verbatim from `rct::RCTTypeNull` and friends.
pub mod rct_type {
    /// No RingCT data. The base section is the single type byte.
    pub const NULL: u8 = 0;
    /// Original full RingCT.
    pub const FULL: u8 = 1;
    /// Simple RingCT, used with Borromean range proofs.
    pub const SIMPLE: u8 = 2;
    /// Bulletproof RingCT.
    pub const BULLETPROOF: u8 = 3;
    /// Bulletproof v2 RingCT.
    pub const BULLETPROOF2: u8 = 4;
    /// CLSAG RingCT.
    pub const CLSAG: u8 = 5;
    /// Bulletproof+ RingCT.
    pub const BULLETPROOF_PLUS: u8 = 6;
}

/// `CURRENT_TRANSACTION_VERSION` from `cryptonote_config.h`.
///
/// The Zephyr `transaction_prefix` serializer (`cryptonote_basic.h`) does
/// not bound the version: unlike upstream Monero it has no
/// `version == 0 || CURRENT_TRANSACTION_VERSION < version` check, so
/// [`TransactionPrefix::read`] accepts every varint as C++ does (`ZR-05`,
/// re-verified for 08b). The bound is a consensus rule enforced by the node
/// validator: `Blockchain::check_tx_inputs` accepts non-coinbase versions
/// `2..=2` before the Djed hard fork and `2..=CURRENT_TRANSACTION_VERSION`
/// from it, and `prevalidate_miner_transaction` requires a coinbase version
/// above one.
pub const CURRENT_TRANSACTION_VERSION: u64 = 3;

/// Legacy v1 pricing record size (`pricing_record_pre`).
pub const PRICING_RECORD_V1_SIZE: usize = 24;
/// v2 pricing record size.
pub const PRICING_RECORD_V2_SIZE: usize = 120;
/// v3 pricing record size.
pub const PRICING_RECORD_V3_SIZE: usize = 136;
/// v4 pricing record size, including `yield_price`.
pub const PRICING_RECORD_V4_SIZE: usize = 144;

/// Length in bytes of the oracle signature stored in every non-v1 record.
pub const PRICING_RECORD_SIGNATURE_LEN: usize = 64;

/// Size in bytes of the pricing record carried by a block header at the given
/// hard-fork `major_version`, mirroring the version branch in
/// `block_header::BEGIN_SERIALIZE()`.
#[must_use]
pub const fn pricing_record_size(major_version: u8) -> usize {
    if major_version >= HF_VERSION_V6 {
        PRICING_RECORD_V4_SIZE
    } else if major_version >= HF_VERSION_PR_UPDATE {
        PRICING_RECORD_V3_SIZE
    } else if major_version >= HF_VERSION_DJED {
        PRICING_RECORD_V2_SIZE
    } else {
        PRICING_RECORD_V1_SIZE
    }
}

/// `txin_gen` variant tag.
const TXIN_GEN: u8 = 0xff;
/// `txin_to_script` variant tag.
const TXIN_TO_SCRIPT: u8 = 0x00;
/// `txin_to_scripthash` variant tag.
const TXIN_TO_SCRIPTHASH: u8 = 0x01;
/// `txin_zephyr_key` variant tag.
const TXIN_ZEPHYR_KEY: u8 = 0x02;

/// `txout_to_script` variant tag.
const TXOUT_TO_SCRIPT: u8 = 0x00;
/// `txout_to_scripthash` variant tag.
const TXOUT_TO_SCRIPTHASH: u8 = 0x01;
/// `txout_zephyr_tagged_key` variant tag.
const TXOUT_ZEPHYR_TAGGED_KEY: u8 = 0x02;

/// A 64 byte ring signature.
pub type Signature = [u8; 64];

/// A public key used as a one-time output or destination key.
pub type PublicKey = [u8; 32];

/// A key image.
pub type KeyImage = [u8; 32];

/// The `txout_to_script` target: a public key set plus an unlock script.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxOutToScript {
    /// Public keys referenced by the script.
    pub keys: Vec<PublicKey>,
    /// The raw unlock script.
    pub script: Vec<u8>,
}

impl TxOutToScript {
    /// Serialize this target.
    pub fn write(&self, w: &mut Writer) {
        w.write_varint(self.keys.len() as u64);
        for key in &self.keys {
            w.write_bytes(key);
        }
        w.write_var_bytes(&self.script);
    }

    /// Deserialize this target.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let count = read_count(r)?;
        let mut keys = Vec::with_capacity(prealloc(count));
        for _ in 0..count {
            keys.push(r.read_array::<32>()?);
        }
        let script = r.read_var_bytes()?.to_vec();
        Ok(Self { keys, script })
    }
}

/// An output target, mirroring `txout_target_v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxOutTarget {
    /// `txout_to_script` (tag `0x00`).
    ToScript(TxOutToScript),
    /// `txout_to_scripthash` (tag `0x01`).
    ToScriptHash(Hash),
    /// `txout_zephyr_tagged_key` (tag `0x02`).
    TaggedKey {
        /// One-time destination public key.
        key: PublicKey,
        /// Asset type string, preserved verbatim.
        asset_type: Vec<u8>,
        /// One byte view tag.
        view_tag: u8,
    },
}

impl TxOutTarget {
    /// Serialize this target.
    pub fn write(&self, w: &mut Writer) {
        match self {
            Self::ToScript(script) => {
                w.write_u8(TXOUT_TO_SCRIPT);
                script.write(w);
            }
            Self::ToScriptHash(hash) => {
                w.write_u8(TXOUT_TO_SCRIPTHASH);
                w.write_bytes(hash);
            }
            Self::TaggedKey {
                key,
                asset_type,
                view_tag,
            } => {
                w.write_u8(TXOUT_ZEPHYR_TAGGED_KEY);
                w.write_bytes(key);
                w.write_var_bytes(asset_type);
                w.write_u8(*view_tag);
            }
        }
    }

    /// Deserialize this target.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let tag = r.read_u8()?;
        match tag {
            TXOUT_TO_SCRIPT => Ok(Self::ToScript(TxOutToScript::read(r)?)),
            TXOUT_TO_SCRIPTHASH => Ok(Self::ToScriptHash(r.read_array::<32>()?)),
            TXOUT_ZEPHYR_TAGGED_KEY => {
                let key = r.read_array::<32>()?;
                let asset_type = r.read_var_bytes()?.to_vec();
                let view_tag = r.read_u8()?;
                Ok(Self::TaggedKey {
                    key,
                    asset_type,
                    view_tag,
                })
            }
            other => Err(CodecError::UnknownVariantTag(other)),
        }
    }

    /// The asset type bytes, if this is a tagged-key output.
    #[must_use]
    pub fn asset_type(&self) -> Option<&[u8]> {
        match self {
            Self::TaggedKey { asset_type, .. } => Some(asset_type),
            _ => None,
        }
    }
}

/// A transaction output, mirroring `tx_out`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    /// Output amount in atomic units.
    pub amount: u64,
    /// Output target.
    pub target: TxOutTarget,
}

impl TxOut {
    /// Serialize this output.
    pub fn write(&self, w: &mut Writer) {
        w.write_varint(self.amount);
        self.target.write(w);
    }

    /// Deserialize this output.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let amount = r.read_varint()?;
        let target = TxOutTarget::read(r)?;
        Ok(Self { amount, target })
    }
}

/// A transaction input, mirroring `txin_v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxIn {
    /// `txin_gen`, the coinbase input (tag `0xff`).
    Gen {
        /// Height at which this block is mined.
        height: u64,
    },
    /// `txin_to_script` (tag `0x00`).
    ToScript {
        /// Previous transaction id.
        prev: Hash,
        /// Previous output index.
        prevout: u64,
        /// Signature set.
        sigset: Vec<u8>,
    },
    /// `txin_to_scripthash` (tag `0x01`).
    ToScriptHash {
        /// Previous transaction id.
        prev: Hash,
        /// Previous output index.
        prevout: u64,
        /// Script of the referenced output.
        script: TxOutToScript,
        /// Signature set.
        sigset: Vec<u8>,
    },
    /// `txin_zephyr_key`, a RingCT spend (tag `0x02`).
    Key {
        /// Input amount in atomic units.
        amount: u64,
        /// Asset type string, preserved verbatim.
        asset_type: Vec<u8>,
        /// Relative key offsets of the ring members.
        key_offsets: Vec<u64>,
        /// Key image proving this input is unspent.
        k_image: KeyImage,
    },
}

impl TxIn {
    /// Serialize this input.
    pub fn write(&self, w: &mut Writer) {
        match self {
            Self::Gen { height } => {
                w.write_u8(TXIN_GEN);
                w.write_varint(*height);
            }
            Self::ToScript {
                prev,
                prevout,
                sigset,
            } => {
                w.write_u8(TXIN_TO_SCRIPT);
                w.write_bytes(prev);
                w.write_varint(*prevout);
                w.write_var_bytes(sigset);
            }
            Self::ToScriptHash {
                prev,
                prevout,
                script,
                sigset,
            } => {
                w.write_u8(TXIN_TO_SCRIPTHASH);
                w.write_bytes(prev);
                w.write_varint(*prevout);
                script.write(w);
                w.write_var_bytes(sigset);
            }
            Self::Key {
                amount,
                asset_type,
                key_offsets,
                k_image,
            } => {
                w.write_u8(TXIN_ZEPHYR_KEY);
                w.write_varint(*amount);
                w.write_var_bytes(asset_type);
                w.write_varint(key_offsets.len() as u64);
                for offset in key_offsets {
                    w.write_varint(*offset);
                }
                w.write_bytes(k_image);
            }
        }
    }

    /// Deserialize this input.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let tag = r.read_u8()?;
        match tag {
            TXIN_GEN => Ok(Self::Gen {
                height: r.read_varint()?,
            }),
            TXIN_TO_SCRIPT => {
                let prev = r.read_array::<32>()?;
                let prevout = r.read_varint()?;
                let sigset = r.read_var_bytes()?.to_vec();
                Ok(Self::ToScript {
                    prev,
                    prevout,
                    sigset,
                })
            }
            TXIN_TO_SCRIPTHASH => {
                let prev = r.read_array::<32>()?;
                let prevout = r.read_varint()?;
                let script = TxOutToScript::read(r)?;
                let sigset = r.read_var_bytes()?.to_vec();
                Ok(Self::ToScriptHash {
                    prev,
                    prevout,
                    script,
                    sigset,
                })
            }
            TXIN_ZEPHYR_KEY => {
                let amount = r.read_varint()?;
                let asset_type = r.read_var_bytes()?.to_vec();
                let key_offsets = read_varint_vec(r)?;
                let k_image = r.read_array::<32>()?;
                Ok(Self::Key {
                    amount,
                    asset_type,
                    key_offsets,
                    k_image,
                })
            }
            other => Err(CodecError::UnknownVariantTag(other)),
        }
    }

    /// Number of ring signatures contributed by this input.
    ///
    /// Only `txin_zephyr_key` inputs carry signatures, one per key offset.
    #[must_use]
    pub fn signature_count(&self) -> usize {
        match self {
            Self::Key { key_offsets, .. } => key_offsets.len(),
            _ => 0,
        }
    }

    /// The asset type bytes, if this is a key input.
    #[must_use]
    pub fn asset_type(&self) -> Option<&[u8]> {
        match self {
            Self::Key { asset_type, .. } => Some(asset_type),
            _ => None,
        }
    }
}

/// The serialized prefix of a transaction, mirroring `transaction_prefix`.
///
/// Unlike the prompt's summary, the C++ reference serializes
/// `pricing_record_height`, `amount_burnt`, and `amount_minted`
/// unconditionally; they are simply zero on pre-Djed and miner transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionPrefix {
    /// Transaction version (1 or higher).
    pub version: u64,
    /// Unlock time in blocks or seconds.
    pub unlock_time: u64,
    /// Inputs.
    pub vin: Vec<TxIn>,
    /// Outputs.
    pub vout: Vec<TxOut>,
    /// Arbitrary extra data.
    pub extra: Vec<u8>,
    /// Block height whose pricing record this transaction references.
    pub pricing_record_height: u64,
    /// Amount burnt by a conversion transaction.
    pub amount_burnt: u64,
    /// Amount minted by a conversion transaction.
    pub amount_minted: u64,
}

impl TransactionPrefix {
    /// Serialize this prefix.
    pub fn write(&self, w: &mut Writer) {
        w.write_varint(self.version);
        w.write_varint(self.unlock_time);
        w.write_varint(self.vin.len() as u64);
        for input in &self.vin {
            input.write(w);
        }
        w.write_varint(self.vout.len() as u64);
        for output in &self.vout {
            output.write(w);
        }
        w.write_var_bytes(&self.extra);
        w.write_varint(self.pricing_record_height);
        w.write_varint(self.amount_burnt);
        w.write_varint(self.amount_minted);
    }

    /// Deserialize this prefix.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let version = r.read_varint()?;
        let unlock_time = r.read_varint()?;

        let vin_count = read_count(r)?;
        let mut vin = Vec::with_capacity(prealloc(vin_count));
        for _ in 0..vin_count {
            vin.push(TxIn::read(r)?);
        }

        let vout_count = read_count(r)?;
        let mut vout = Vec::with_capacity(prealloc(vout_count));
        for _ in 0..vout_count {
            vout.push(TxOut::read(r)?);
        }

        let extra = r.read_var_bytes()?.to_vec();
        let pricing_record_height = r.read_varint()?;
        let amount_burnt = r.read_varint()?;
        let amount_minted = r.read_varint()?;

        Ok(Self {
            version,
            unlock_time,
            vin,
            vout,
            extra,
            pricing_record_height,
            amount_burnt,
            amount_minted,
        })
    }

    /// Serialize this prefix to a fresh byte vector.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// Keccak-256 hash of the serialized prefix.
    #[must_use]
    pub fn hash(&self) -> Hash {
        cn_fast_hash(&self.to_bytes())
    }
}

/// A complete transaction, mirroring the `transaction` class.
///
/// The RingCT base and prunable sections are retained as raw byte slices. This
/// keeps the transaction codec independent of the RingCT proof internals while
/// still reproducing the exact wire bytes and the three-way transaction hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// Serialized transaction prefix.
    pub prefix: TransactionPrefix,
    /// Version 1 ring signatures, one entry per input. Empty for version 2+.
    pub signatures: Vec<Vec<Signature>>,
    /// Raw RingCT base section, including the leading type byte. Version 2+.
    pub rct_base: Vec<u8>,
    /// Raw RingCT prunable section. Version 2+.
    pub rct_prunable: Vec<u8>,
}

impl Transaction {
    /// True when the first input is a coinbase input.
    #[must_use]
    pub fn is_coinbase(&self) -> bool {
        matches!(self.prefix.vin.first(), Some(TxIn::Gen { .. }))
    }

    /// RingCT type byte, or `None` for a version 1 transaction.
    #[must_use]
    pub fn rct_type(&self) -> Option<u8> {
        self.rct_base.first().copied()
    }

    /// Serialize this transaction.
    pub fn write(&self, w: &mut Writer) {
        self.prefix.write(w);
        if self.prefix.version == 1 {
            for sigs in &self.signatures {
                for sig in sigs {
                    w.write_bytes(sig);
                }
            }
        } else {
            w.write_bytes(&self.rct_base);
            w.write_bytes(&self.rct_prunable);
        }
    }

    /// Deserialize a transaction from a reader without requiring end-of-input.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let prefix = TransactionPrefix::read(r)?;
        let (signatures, rct_base, rct_prunable) = if prefix.version == 1 {
            let mut signatures = Vec::with_capacity(prefix.vin.len());
            for input in &prefix.vin {
                let count = input.signature_count();
                let mut sigs = Vec::with_capacity(prealloc(count));
                for _ in 0..count {
                    sigs.push(r.read_array::<64>()?);
                }
                signatures.push(sigs);
            }
            (signatures, Vec::new(), Vec::new())
        } else if prefix.vin.is_empty() {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            let base_size = rct_base_size(r.rest(), &prefix)?;
            let rct_base = r.read_bytes(base_size)?.to_vec();
            // A null RingCT type carries no prunable section; only read the
            // remaining input as prunable bytes for non-null types.
            let rct_prunable = if rct_base.first() == Some(&rct_type::NULL) {
                Vec::new()
            } else {
                r.read_bytes(r.remaining())?.to_vec()
            };
            (Vec::new(), rct_base, rct_prunable)
        };
        Ok(Self {
            prefix,
            signatures,
            rct_base,
            rct_prunable,
        })
    }

    /// Serialize this transaction to a fresh byte vector.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// True when the prefix marks a conversion, which carries `maskSums`.
    #[must_use]
    pub fn is_conversion(&self) -> bool {
        self.prefix.amount_burnt > 0 && self.prefix.amount_minted > 0
    }

    /// Ring size used by `serialize_rctsig_prunable`: the key offset count
    /// of the first input, or zero when there is no key input.
    #[must_use]
    pub fn ring_size(&self) -> usize {
        match self.prefix.vin.first() {
            Some(TxIn::Key { key_offsets, .. }) => key_offsets.len(),
            _ => 0,
        }
    }

    /// Decode the raw RingCT sections into typed structures.
    ///
    /// The decoded value re-encodes to exactly `rct_base || rct_prunable`.
    pub fn rct(&self) -> Result<RctSig, CodecError> {
        if self.prefix.version == 1 {
            return Err(CodecError::UnknownVariantTag(0));
        }
        let mut bytes = Vec::with_capacity(self.rct_base.len() + self.rct_prunable.len());
        bytes.extend_from_slice(&self.rct_base);
        bytes.extend_from_slice(&self.rct_prunable);
        RctSig::from_bytes(
            &bytes,
            self.prefix.vin.len(),
            self.prefix.vout.len(),
            self.ring_size(),
            self.is_conversion(),
        )
    }

    /// Build a version 2+ transaction from a prefix and typed RingCT data.
    pub fn from_rct(prefix: TransactionPrefix, rct: &RctSig) -> Result<Self, CodecError> {
        let tx = Self {
            signatures: Vec::new(),
            rct_base: rct.base_bytes()?,
            rct_prunable: rct.prunable_bytes()?,
            prefix,
        };
        rct.validate(
            tx.prefix.vin.len(),
            tx.prefix.vout.len(),
            tx.ring_size(),
            tx.is_conversion(),
        )?;
        Ok(tx)
    }

    /// Deserialize a complete transaction, rejecting trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    /// Keccak-256 hash of the serialized prefix.
    #[must_use]
    pub fn prefix_hash(&self) -> Hash {
        self.prefix.hash()
    }

    /// The transaction id, matching `get_transaction_hash`.
    ///
    /// Version 1 hashes the whole blob. Version 2+ hashes the Keccak digest of
    /// the prefix, the RingCT base section, and the RingCT prunable section
    /// (or the null hash when the RingCT type is null).
    #[must_use]
    pub fn hash(&self) -> Hash {
        if self.prefix.version == 1 {
            return cn_fast_hash(&self.to_bytes());
        }
        let prefix_hash = self.prefix_hash();
        let base_hash = cn_fast_hash(&self.rct_base);
        let prunable_hash = match self.rct_base.first() {
            Some(&rct_type::NULL) | None => NULL_HASH,
            Some(_) => cn_fast_hash(&self.rct_prunable),
        };
        hash_three(&prefix_hash, &base_hash, &prunable_hash)
    }
}

/// A block header, mirroring `block_header`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    /// Major hard-fork version.
    pub major_version: u8,
    /// Minor version, used as a voting signal.
    pub minor_version: u8,
    /// Block timestamp in seconds.
    pub timestamp: u64,
    /// Previous block id.
    pub prev_id: Hash,
    /// Proof of work nonce.
    pub nonce: u32,
    /// Raw pricing record bytes, sized by [`pricing_record_size`].
    pub pricing_record: Vec<u8>,
}

impl BlockHeader {
    /// Serialize this header.
    pub fn write(&self, w: &mut Writer) {
        w.write_varint(u64::from(self.major_version));
        w.write_varint(u64::from(self.minor_version));
        w.write_varint(self.timestamp);
        w.write_bytes(&self.prev_id);
        w.write_u32(self.nonce);
        w.write_bytes(&self.pricing_record);
    }

    /// Deserialize this header.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let major_version =
            u8::try_from(r.read_varint()?).map_err(|_| CodecError::LengthOverflow)?;
        let minor_version =
            u8::try_from(r.read_varint()?).map_err(|_| CodecError::LengthOverflow)?;
        let timestamp = r.read_varint()?;
        let prev_id = r.read_array::<32>()?;
        let nonce = r.read_u32()?;
        let pricing_record = r.read_bytes(pricing_record_size(major_version))?.to_vec();
        Ok(Self {
            major_version,
            minor_version,
            timestamp,
            prev_id,
            nonce,
            pricing_record,
        })
    }

    /// Serialize this header to a fresh byte vector.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }
}

/// A block, mirroring the `block` class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Block header.
    pub header: BlockHeader,
    /// Coinbase transaction.
    pub miner_tx: Transaction,
    /// Non-coinbase transaction ids, in order.
    pub tx_hashes: Vec<Hash>,
}

impl Block {
    /// Serialize this block.
    pub fn write(&self, w: &mut Writer) {
        self.header.write(w);
        self.miner_tx.write(w);
        w.write_varint(self.tx_hashes.len() as u64);
        for hash in &self.tx_hashes {
            w.write_bytes(hash);
        }
    }

    /// Deserialize this block.
    pub fn read(r: &mut Reader) -> Result<Self, CodecError> {
        let header = BlockHeader::read(r)?;
        let miner_tx = Transaction::read(r)?;
        let count = read_count(r)?;
        let mut tx_hashes = Vec::with_capacity(prealloc(count));
        for _ in 0..count {
            tx_hashes.push(r.read_array::<32>()?);
        }
        Ok(Self {
            header,
            miner_tx,
            tx_hashes,
        })
    }

    /// Serialize this block to a fresh byte vector.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// Deserialize a complete block, rejecting trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let block = Self::read(&mut r)?;
        r.finish()?;
        Ok(block)
    }

    /// The block hashing blob, matching `get_block_hashing_blob`.
    ///
    /// This is the serialized header, followed by the transaction tree root and
    /// the transaction count varint.
    #[must_use]
    pub fn hashing_blob(&self) -> Vec<u8> {
        let mut hashes = Vec::with_capacity(1 + self.tx_hashes.len());
        hashes.push(self.miner_tx.hash());
        hashes.extend_from_slice(&self.tx_hashes);
        let tree_root = tree_hash(&hashes);

        let mut w = Writer::new();
        self.header.write(&mut w);
        w.write_bytes(&tree_root);
        w.write_varint((self.tx_hashes.len() + 1) as u64);
        w.into_bytes()
    }

    /// The block id, matching `get_block_hash`.
    ///
    /// The C++ reference computes this with `get_object_hash` on a `blobdata`,
    /// which serialises the hashing blob as a varint length prefixed string
    /// before hashing. The leading length varint is therefore part of the
    /// consensus hash.
    #[must_use]
    pub fn id(&self) -> Hash {
        let blob = self.hashing_blob();
        let mut w = Writer::new();
        w.write_varint(blob.len() as u64);
        w.write_bytes(&blob);
        cn_fast_hash(w.as_slice())
    }
}

/// Largest number of elements reserved up front for an untrusted count.
///
/// `read_count` bounds a count by the remaining input bytes, but one wire byte
/// can decode into a much larger in-memory element (about 112 bytes for a
/// `TxIn`). Reserving `count` elements for a 100 MB blob would request
/// gigabytes before a single element is parsed, and an allocation failure
/// aborts the process. Vectors still grow to their real size as elements
/// decode successfully.
pub const MAX_PREALLOC: usize = 4096;

/// Capacity to reserve for `count` untrusted elements.
#[must_use]
pub const fn prealloc(count: usize) -> usize {
    if count < MAX_PREALLOC {
        count
    } else {
        MAX_PREALLOC
    }
}

/// Read a container element count and reject counts larger than the remaining
/// input, mirroring the allocation guard in the C++ container reader.
fn read_count(r: &mut Reader) -> Result<usize, CodecError> {
    let count = r.read_varint()?;
    let count = usize::try_from(count).map_err(|_| CodecError::LengthOverflow)?;
    if count > r.remaining() {
        return Err(CodecError::LengthOverflow);
    }
    Ok(count)
}

/// Read a `std::vector<uint64_t>` whose elements are serialized as varints.
fn read_varint_vec(r: &mut Reader) -> Result<Vec<u64>, CodecError> {
    let count = read_count(r)?;
    let mut out = Vec::with_capacity(prealloc(count));
    for _ in 0..count {
        out.push(r.read_varint()?);
    }
    Ok(out)
}

/// Size of the serialized RingCT base section, selected by the leading type
/// byte and the transaction shape, mirroring `serialize_rctsig_base`.
fn rct_base_size(input: &[u8], prefix: &TransactionPrefix) -> Result<usize, CodecError> {
    let mut r = Reader::new(input);
    let rct_type = r.read_u8()?;
    if rct_type == rct_type::NULL {
        return Ok(1);
    }
    if !matches!(
        rct_type,
        rct_type::FULL
            | rct_type::SIMPLE
            | rct_type::BULLETPROOF
            | rct_type::BULLETPROOF2
            | rct_type::CLSAG
            | rct_type::BULLETPROOF_PLUS
    ) {
        return Err(CodecError::UnknownVariantTag(rct_type));
    }

    // The transaction fee varint is present for every non-null RingCT type.
    r.read_varint()?;
    let fee_len = r.position() - 1;

    let inputs = prefix.vin.len();
    let outputs = prefix.vout.len();
    let mut size = 1 + fee_len;

    // Simple RingCT carries `inputs` pseudo output commitments.
    if rct_type == rct_type::SIMPLE {
        size += inputs * 32;
    }

    // Bulletproof v2 and later replace the 32 byte ECDH mask with an 8 byte
    // truncated amount commitment.
    let ecdh_size = if matches!(
        rct_type,
        rct_type::BULLETPROOF2 | rct_type::CLSAG | rct_type::BULLETPROOF_PLUS
    ) {
        8
    } else {
        64
    };
    size += outputs * ecdh_size;
    size += outputs * 32;

    // Conversion transactions append two mask sums.
    if prefix.amount_burnt > 0 && prefix.amount_minted > 0 {
        size += 64;
    }

    Ok(size)
}

/// Parse the asset type bytes into a typed asset, if recognized.
#[must_use]
pub fn decode_asset(bytes: &[u8]) -> Option<Asset> {
    let text = core::str::from_utf8(bytes).ok()?;
    Asset::parse_any(text)
}
