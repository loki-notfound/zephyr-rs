//! Multi-asset Zephyr wallet scanning and balance tracking.
//!
//! This crate is the pure data layer used by a future wallet frontend. It
//! currently implements output ownership detection for view-tagged
//! transactions, per-asset balances, and height based reorg rollback. RingCT
//! amount decryption is added by the dedicated wallet prompt.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use thiserror::Error;
use zephyr_crypto::{
    derive_public_key, derive_view_tag, key_derivation, subaddress_public_keys, AddressKind,
    CryptoError, Hash, KeyDerivation, KeyImage, PublicKey, SecretKey, ViewTag,
};
use zephyr_primitives::{Asset, Network};

/// Errors returned by wallet helpers.
#[derive(Debug, Error)]
pub enum WalletError {
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A subaddress index was not registered.
    #[error("unknown subaddress {major}/{minor}")]
    UnknownSubaddress {
        /// Major index.
        major: u32,
        /// Minor index.
        minor: u32,
    },
    /// A height was beyond the tracked tip.
    #[error("height {height} is above tip {tip}")]
    HeightAboveTip {
        /// Requested height.
        height: u64,
        /// Current tip.
        tip: u64,
    },
}

/// A registered subaddress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subaddress {
    /// Major account index.
    pub major: u32,
    /// Minor address index.
    pub minor: u32,
    /// Derived spend public key.
    pub spend: PublicKey,
    /// Derived view public key.
    pub view: PublicKey,
}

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
    /// Decrypted amount in atomic units. RingCT decryption fills this for real
    /// chain data; the scaffold accepts a plaintext amount for parity tests.
    pub amount: u64,
}

/// A transaction candidate presented to the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannableTransaction {
    /// Transaction hash.
    pub hash: Hash,
    /// Transaction public key.
    pub tx_public_key: PublicKey,
    /// Outputs to test.
    pub outputs: Vec<ScannableOutput>,
}

/// The result of a successful scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub derivation: KeyDerivation,
    /// Subaddress that owns the output. `None` means the primary address.
    pub subaddress: Option<(u32, u32)>,
    /// Height at which the output was observed.
    pub height: u64,
    /// Key image once known.
    pub key_image: Option<KeyImage>,
}

/// A multi-asset wallet view.
#[derive(Debug, Clone)]
pub struct WalletScanner {
    network: Network,
    view_secret: SecretKey,
    spend_public: PublicKey,
    subaddresses: Vec<Subaddress>,
}

impl WalletScanner {
    /// Create a scanner for the primary address and derive the requested
    /// subaddresses `(major, minor)`.
    pub fn new(
        network: Network,
        spend_public: PublicKey,
        view_secret: SecretKey,
        subaddress_indexes: &[(u32, u32)],
    ) -> Self {
        let mut subaddresses = Vec::with_capacity(subaddress_indexes.len());
        for (major, minor) in subaddress_indexes {
            let (spend, view) = subaddress_public_keys(&spend_public, &view_secret, *major, *minor);
            subaddresses.push(Subaddress {
                major: *major,
                minor: *minor,
                spend,
                view,
            });
        }
        Self {
            network,
            view_secret,
            spend_public,
            subaddresses,
        }
    }

    /// Network this scanner operates on.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Registered subaddresses.
    #[must_use]
    pub fn subaddresses(&self) -> &[Subaddress] {
        &self.subaddresses
    }

    /// Try to claim one output. Returns the owning address when the view tag
    /// and derived one-time key both match.
    pub fn scan_output(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        height: u64,
    ) -> Result<Option<OwnedOutput>, WalletError> {
        let derivation = key_derivation(&tx.tx_public_key, &self.view_secret)?;
        let expected_tag = derive_view_tag(&derivation, output.index);
        if expected_tag != output.view_tag {
            return Ok(None);
        }

        if derive_public_key(&derivation, output.index, &self.spend_public)? == output.key {
            return Ok(Some(OwnedOutput {
                tx_hash: tx.hash,
                output_index: output.index,
                asset: output.asset,
                amount: output.amount,
                public_key: output.key,
                derivation,
                subaddress: None,
                height,
                key_image: None,
            }));
        }

        for subaddress in &self.subaddresses {
            if derive_public_key(&derivation, output.index, &subaddress.spend)? == output.key {
                return Ok(Some(OwnedOutput {
                    tx_hash: tx.hash,
                    output_index: output.index,
                    asset: output.asset,
                    amount: output.amount,
                    public_key: output.key,
                    derivation,
                    subaddress: Some((subaddress.major, subaddress.minor)),
                    height,
                    key_image: None,
                }));
            }
        }
        Ok(None)
    }

    /// Scan every output in a transaction.
    pub fn scan_transaction(
        &self,
        tx: &ScannableTransaction,
        height: u64,
    ) -> Result<Vec<OwnedOutput>, WalletError> {
        let mut owned = Vec::new();
        for output in &tx.outputs {
            if let Some(found) = self.scan_output(tx, output, height)? {
                owned.push(found);
            }
        }
        Ok(owned)
    }
}

/// Per-asset balance snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Balances {
    /// ZPH balance.
    pub zph: u64,
    /// ZSD balance.
    pub zsd: u64,
    /// ZRS balance.
    pub zrs: u64,
    /// ZYS balance.
    pub zys: u64,
}

impl Balances {
    /// Read a single asset balance.
    #[must_use]
    pub const fn get(self, asset: Asset) -> u64 {
        match asset {
            Asset::Zph => self.zph,
            Asset::Zsd => self.zsd,
            Asset::Zrs => self.zrs,
            Asset::Zys => self.zys,
        }
    }

    /// Add to a single asset balance.
    pub fn add(&mut self, asset: Asset, amount: u64) {
        let slot = match asset {
            Asset::Zph => &mut self.zph,
            Asset::Zsd => &mut self.zsd,
            Asset::Zrs => &mut self.zrs,
            Asset::Zys => &mut self.zys,
        };
        *slot = slot.saturating_add(amount);
    }

    /// Subtract from a single asset balance.
    pub fn subtract(&mut self, asset: Asset, amount: u64) {
        let slot = match asset {
            Asset::Zph => &mut self.zph,
            Asset::Zsd => &mut self.zsd,
            Asset::Zrs => &mut self.zrs,
            Asset::Zys => &mut self.zys,
        };
        *slot = slot.saturating_sub(amount);
    }
}

/// A height indexed output ledger.
#[derive(Debug, Clone, Default)]
pub struct BalanceTracker {
    outputs: Vec<OwnedOutput>,
    tip_height: u64,
}

impl BalanceTracker {
    /// Create an empty tracker at height zero.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            outputs: Vec::new(),
            tip_height: 0,
        }
    }

    /// Current tip height.
    #[must_use]
    pub const fn tip_height(&self) -> u64 {
        self.tip_height
    }

    /// Record an owned output.
    pub fn insert(&mut self, output: OwnedOutput) {
        self.tip_height = self.tip_height.max(output.height);
        self.outputs.push(output);
    }

    /// Roll back every output above `height`, returning their count.
    pub fn rollback_above(&mut self, height: u64) -> Result<usize, WalletError> {
        if height > self.tip_height {
            return Err(WalletError::HeightAboveTip {
                height,
                tip: self.tip_height,
            });
        }
        let before = self.outputs.len();
        self.outputs.retain(|output| output.height <= height);
        self.tip_height = height;
        Ok(before - self.outputs.len())
    }

    /// Compute balances, optionally treating outputs at or below `min_height`
    /// as locked.
    #[must_use]
    pub fn balances(&self, spendable_above: Option<u64>) -> Balances {
        let mut balances = Balances::default();
        for output in &self.outputs {
            if let Some(min_height) = spendable_above {
                if output.height <= min_height {
                    continue;
                }
            }
            balances.add(output.asset, output.amount());
        }
        balances
    }

    /// Total number of tracked outputs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.outputs.len()
    }

    /// True when no outputs are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty()
    }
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
}
