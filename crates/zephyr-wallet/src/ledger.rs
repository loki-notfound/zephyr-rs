//! Per-asset UTXO balances and deterministic reorg rollback.

use zephyr_crypto::KeyImage;
use zephyr_primitives::types::{Block, Transaction, TxIn};
use zephyr_primitives::Asset;

use crate::scanner::WalletScanner;
use crate::transaction::{OwnedOutput, ScannableTransaction};
use crate::WalletError;

/// Blocks required before a coinbase output unlocks.
pub const COINBASE_UNLOCK_BLOCKS: u64 = 60;
/// Blocks required before a normal output unlocks.
pub const NORMAL_UNLOCK_BLOCKS: u64 = 10;

/// Total and unlocked atomic balance for one asset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AssetBalance {
    /// All currently owned, unspent outputs.
    pub total_atomic: u64,
    /// Unspent outputs old enough to spend at the queried chain height.
    pub unlocked_atomic: u64,
}

/// Per-asset balance snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Balances {
    /// ZPH balance.
    pub zph: AssetBalance,
    /// ZSD balance.
    pub zsd: AssetBalance,
    /// ZRS balance.
    pub zrs: AssetBalance,
    /// ZYS balance.
    pub zys: AssetBalance,
}

impl Balances {
    /// Read a single asset balance.
    #[must_use]
    pub const fn get(self, asset: Asset) -> AssetBalance {
        match asset {
            Asset::Zph => self.zph,
            Asset::Zsd => self.zsd,
            Asset::Zrs => self.zrs,
            Asset::Zys => self.zys,
        }
    }

    fn add(&mut self, asset: Asset, total: u64, unlocked: u64) {
        let slot = match asset {
            Asset::Zph => &mut self.zph,
            Asset::Zsd => &mut self.zsd,
            Asset::Zrs => &mut self.zrs,
            Asset::Zys => &mut self.zys,
        };
        slot.total_atomic = slot.total_atomic.saturating_add(total);
        slot.unlocked_atomic = slot.unlocked_atomic.saturating_add(unlocked);
    }
}

#[derive(Debug, Clone)]
struct TrackedOutput {
    output: OwnedOutput,
    spent_height: Option<u64>,
}

/// A height indexed multi-asset UTXO ledger. Spent key images are tracked even
/// in view-only mode; associating them with owned outputs requires a spend-key
/// scanner.
#[derive(Debug, Clone, Default)]
pub struct BalanceTracker {
    outputs: Vec<TrackedOutput>,
    spent_key_images: Vec<(KeyImage, u64)>,
    tip_height: u64,
}

impl BalanceTracker {
    /// Create an empty tracker at height zero.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            outputs: Vec::new(),
            spent_key_images: Vec::new(),
            tip_height: 0,
        }
    }

    /// Current tip height.
    #[must_use]
    pub const fn tip_height(&self) -> u64 {
        self.tip_height
    }

    /// Record an owned output, ignoring exact rescans of the same output.
    pub fn insert(&mut self, output: OwnedOutput) {
        if self.outputs.iter().any(|tracked| {
            tracked.output.tx_hash == output.tx_hash
                && tracked.output.output_index == output.output_index
        }) {
            return;
        }
        self.tip_height = self.tip_height.max(output.height);
        self.outputs.push(TrackedOutput {
            output,
            spent_height: None,
        });
    }

    /// Record a key image spent at `height`, marking the matching owned output
    /// spent when its key image is known.
    pub fn record_spent_key_image(&mut self, key_image: KeyImage, height: u64) {
        if self
            .spent_key_images
            .iter()
            .any(|(known, _)| *known == key_image)
        {
            return;
        }
        self.spent_key_images.push((key_image, height));
        for tracked in &mut self.outputs {
            if tracked.output.key_image == Some(key_image) && tracked.spent_height.is_none() {
                tracked.spent_height = Some(height);
            }
        }
        self.tip_height = self.tip_height.max(height);
    }

    /// Scan a block's miner transaction and supplied transaction bodies, add
    /// owned outputs, and record all spent key images. Returns the number of
    /// newly discovered owned outputs.
    pub fn scan_block(
        &mut self,
        scanner: &WalletScanner,
        height: u64,
        block: &Block,
        transactions: &[Transaction],
    ) -> Result<usize, WalletError> {
        let mut discovered = 0;
        for tx in std::iter::once(&block.miner_tx).chain(transactions.iter()) {
            let candidate = ScannableTransaction::from_transaction(tx)?;
            for output in scanner.scan_transaction(&candidate, height)? {
                let is_new = !self.outputs.iter().any(|tracked| {
                    tracked.output.tx_hash == output.tx_hash
                        && tracked.output.output_index == output.output_index
                });
                self.insert(output);
                discovered += usize::from(is_new);
            }
            for input in &tx.prefix.vin {
                if let TxIn::Key { k_image, .. } = input {
                    self.record_spent_key_image(KeyImage(*k_image), height);
                }
            }
        }
        self.tip_height = self.tip_height.max(height);
        Ok(discovered)
    }

    /// Roll back to `new_height`: remove orphaned outputs, restore outputs
    /// spent above it, and forget key images spent above it. Returns the number
    /// of removed outputs.
    pub fn pop_blocks(&mut self, new_height: u64) -> Result<usize, WalletError> {
        if new_height > self.tip_height {
            return Err(WalletError::HeightAboveTip {
                height: new_height,
                tip: self.tip_height,
            });
        }
        let before = self.outputs.len();
        self.outputs
            .retain(|tracked| tracked.output.height <= new_height);
        for tracked in &mut self.outputs {
            if tracked
                .spent_height
                .is_some_and(|height| height > new_height)
            {
                tracked.spent_height = None;
            }
        }
        self.spent_key_images
            .retain(|(_, height)| *height <= new_height);
        self.tip_height = new_height;
        Ok(before - self.outputs.len())
    }

    /// Compatibility alias for [`Self::pop_blocks`].
    pub fn rollback_above(&mut self, height: u64) -> Result<usize, WalletError> {
        self.pop_blocks(height)
    }

    /// Compute balances at the current tip, using `tip_height + 1` as the
    /// blockchain height, exactly like the wallet unlock checks.
    #[must_use]
    pub fn balances(&self) -> Balances {
        self.balances_at(self.tip_height.saturating_add(1))
    }

    /// Compute balances at an explicit blockchain height.
    #[must_use]
    pub fn balances_at(&self, blockchain_height: u64) -> Balances {
        let mut balances = Balances::default();
        for tracked in &self.outputs {
            if tracked.spent_height.is_some() {
                continue;
            }
            let output = &tracked.output;
            let unlock_blocks = if output.coinbase {
                COINBASE_UNLOCK_BLOCKS
            } else {
                NORMAL_UNLOCK_BLOCKS
            };
            let unlocked = output.height.saturating_add(unlock_blocks) <= blockchain_height;
            balances.add(
                output.asset,
                output.amount,
                if unlocked { output.amount } else { 0 },
            );
        }
        balances
    }

    /// All tracked outputs, including spent outputs.
    pub fn outputs(&self) -> impl Iterator<Item = &OwnedOutput> {
        self.outputs.iter().map(|tracked| &tracked.output)
    }

    /// Spent key images and the heights at which they were observed.
    pub fn spent_key_images(&self) -> impl Iterator<Item = &(KeyImage, u64)> {
        self.spent_key_images.iter()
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
