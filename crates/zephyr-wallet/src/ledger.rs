//! Per-asset UTXO balances, transfer history, and deterministic reorg rollback.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use zephyr_crypto::{Hash, KeyImage};
use zephyr_primitives::types::{Block, Transaction, TxIn};
use zephyr_primitives::Asset;

use crate::history::TransferRecord;
use crate::scanner::WalletScanner;
use crate::transaction::{OwnedOutput, ScannableTransaction};
use crate::WalletError;

/// Blocks required before a coinbase output unlocks.
pub const COINBASE_UNLOCK_BLOCKS: u64 = 60;
/// Blocks required before a normal output unlocks.
pub const NORMAL_UNLOCK_BLOCKS: u64 = 10;
/// Unlock times below this value are block heights, later values are timestamps.
pub const CRYPTONOTE_MAX_BLOCK_NUMBER: u64 = 500_000_000;
/// `CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS`.
pub const LOCKED_TX_ALLOWED_DELTA_BLOCKS: u64 = 1;
/// `CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V2`.
pub const LOCKED_TX_ALLOWED_DELTA_SECONDS: u64 = 120;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TrackedOutput {
    pub(crate) output: OwnedOutput,
    pub(crate) spent_height: Option<u64>,
}

/// A height indexed multi-asset UTXO ledger. Outputs are deduplicated by
/// transaction id and output index, and key images have constant-time lookup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BalanceTracker {
    #[serde(with = "map_as_pairs")]
    pub(crate) outputs: HashMap<(Hash, u64), TrackedOutput>,
    #[serde(with = "map_as_pairs")]
    pub(crate) spent_key_images: HashMap<KeyImage, u64>,
    pub(crate) tip_height: u64,
    pub(crate) transfers: Vec<TransferRecord>,
    #[serde(with = "map_as_pairs")]
    pub(crate) tx_keys: HashMap<Hash, Vec<zephyr_crypto::SecretKey>>,
}

/// JSON object keys must be strings; these maps have composite keys, so they
/// are persisted as `[key, value]` pair lists.
mod map_as_pairs {
    use std::collections::HashMap;
    use std::hash::Hash;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<K, V, S>(map: &HashMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize,
        V: Serialize,
        S: Serializer,
    {
        serializer.collect_seq(map.iter())
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<HashMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Eq + Hash,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let pairs = Vec::<(K, V)>::deserialize(deserializer)?;
        Ok(pairs.into_iter().collect())
    }
}

impl BalanceTracker {
    /// Create an empty tracker at height zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current tip height.
    #[must_use]
    pub const fn tip_height(&self) -> u64 {
        self.tip_height
    }

    /// Record an owned output, ignoring exact rescans of the same output.
    pub fn insert(&mut self, output: OwnedOutput) {
        self.tip_height = self.tip_height.max(output.height);
        self.outputs
            .entry((output.tx_hash, output.output_index))
            .or_insert(TrackedOutput {
                output,
                spent_height: None,
            });
    }

    /// Record a key image spent at `height`, marking the matching owned output
    /// spent when its key image is known.
    pub fn record_spent_key_image(&mut self, key_image: KeyImage, height: u64) {
        if self.spent_key_images.contains_key(&key_image) {
            return;
        }
        self.spent_key_images.insert(key_image, height);
        for tracked in &mut self.outputs.values_mut() {
            if tracked.output.key_image == Some(key_image) && tracked.spent_height.is_none() {
                tracked.spent_height = Some(height);
            }
        }
        self.tip_height = self.tip_height.max(height);
    }

    /// Record (or move) a spend of `key_image` to the confirmation `height`,
    /// replacing any earlier pending height.
    pub fn confirm_spent_key_image(&mut self, key_image: KeyImage, height: u64) {
        self.spent_key_images.insert(key_image, height);
        for tracked in self.outputs.values_mut() {
            if tracked.output.key_image == Some(key_image) {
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
                let is_new = !self
                    .outputs
                    .contains_key(&(output.tx_hash, output.output_index));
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
    /// spent above it, and forget key images and history above it.
    pub fn pop_blocks(&mut self, new_height: u64) -> Result<usize, WalletError> {
        if new_height > self.tip_height {
            return Err(WalletError::HeightAboveTip {
                height: new_height,
                tip: self.tip_height,
            });
        }
        let before = self.outputs.len();
        self.outputs
            .retain(|_, tracked| tracked.output.height <= new_height);
        for tracked in &mut self.outputs.values_mut() {
            if tracked
                .spent_height
                .is_some_and(|height| height > new_height)
            {
                tracked.spent_height = None;
            }
        }
        self.spent_key_images
            .retain(|_, height| *height <= new_height);
        self.transfers
            .retain(|transfer| transfer.height == 0 || transfer.height <= new_height);
        self.tip_height = new_height;
        Ok(before - self.outputs.len())
    }

    /// Compatibility alias for [`Self::pop_blocks`].
    pub fn rollback_above(&mut self, height: u64) -> Result<usize, WalletError> {
        self.pop_blocks(height)
    }

    /// Compute balances at the current tip without a daemon adjusted time.
    #[must_use]
    pub fn balances(&self) -> Balances {
        self.balances_at_with_time(self.tip_height.saturating_add(1), 0)
    }

    /// Compute balances at an explicit blockchain height. Timestamp locks are
    /// evaluated with a zero adjusted time for compatibility with the original API.
    #[must_use]
    pub fn balances_at(&self, blockchain_height: u64) -> Balances {
        self.balances_at_with_time(blockchain_height, 0)
    }

    /// Compute balances using wallet2's height and daemon adjusted-time rules.
    #[must_use]
    pub fn balances_at_with_time(&self, blockchain_height: u64, adjusted_time: u64) -> Balances {
        let mut balances = Balances::default();
        for tracked in self.outputs.values() {
            if tracked.spent_height.is_some() {
                continue;
            }
            let output = &tracked.output;
            let unlocked = is_transfer_unlocked(output, blockchain_height, adjusted_time);
            balances.add(
                output.asset,
                output.amount,
                if unlocked { output.amount } else { 0 },
            );
        }
        balances
    }

    /// Test the complete wallet2 spend-time and default-age rules for an output.
    #[must_use]
    pub fn output_unlocked(
        output: &OwnedOutput,
        blockchain_height: u64,
        adjusted_time: u64,
    ) -> bool {
        is_transfer_unlocked(output, blockchain_height, adjusted_time)
    }

    /// Select all currently unspent outputs for one asset, newest first.
    #[must_use]
    pub fn spendable_outputs(
        &self,
        asset: Asset,
        blockchain_height: u64,
        adjusted_time: u64,
    ) -> Vec<&OwnedOutput> {
        let mut outputs: Vec<_> = self
            .outputs
            .values()
            .filter(|tracked| tracked.spent_height.is_none())
            .map(|tracked| &tracked.output)
            .filter(|output| {
                output.asset == asset
                    && is_transfer_unlocked(output, blockchain_height, adjusted_time)
            })
            .collect();
        outputs.sort_by_key(|output| std::cmp::Reverse(output.height));
        outputs
    }

    /// All tracked outputs, including spent outputs.
    pub fn outputs(&self) -> impl Iterator<Item = &OwnedOutput> {
        self.outputs.values().map(|tracked| &tracked.output)
    }

    /// Spent key images and the heights at which they were observed.
    pub fn spent_key_images(&self) -> impl Iterator<Item = (&KeyImage, &u64)> {
        self.spent_key_images.iter()
    }

    /// Add or replace a transfer history record by transaction id and category.
    pub fn record_transfer(&mut self, transfer: TransferRecord) {
        if let Some(existing) = self
            .transfers
            .iter_mut()
            .find(|existing| existing.txid == transfer.txid && existing.kind == transfer.kind)
        {
            *existing = transfer;
        } else {
            self.transfers.push(transfer);
        }
    }

    /// Remove the history record for a transaction id and category.
    pub fn remove_transfer(&mut self, txid: &Hash, kind: crate::history::TransferKind) {
        self.transfers
            .retain(|transfer| !(transfer.txid == *txid && transfer.kind == kind));
    }

    /// Transfer history in insertion order.
    #[must_use]
    pub fn transfers(&self) -> &[TransferRecord] {
        &self.transfers
    }

    /// All records for a transaction id.
    #[must_use]
    pub fn transfers_by_txid(&self, txid: &Hash) -> Vec<&TransferRecord> {
        self.transfers
            .iter()
            .filter(|transfer| &transfer.txid == txid)
            .collect()
    }

    /// Save primary and additional transaction secret keys.
    pub fn record_tx_keys(&mut self, txid: Hash, keys: Vec<zephyr_crypto::SecretKey>) {
        self.tx_keys.insert(txid, keys);
    }

    /// Retrieve primary and additional transaction secret keys.
    #[must_use]
    pub fn tx_keys(&self, txid: &Hash) -> Option<&[zephyr_crypto::SecretKey]> {
        self.tx_keys.get(txid).map(Vec::as_slice)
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

/// `wallet2::is_transfer_unlocked`: `is_tx_spendtime_unlocked` on the
/// transaction `unlock_time`, then the default spendable age.
///
/// Real miner transactions carry `unlock_time = height + 60`. A coinbase
/// output recorded with a zero `unlock_time` (synthetic test data) is given
/// the same 60 block lock so it is never spendable early.
fn is_transfer_unlocked(output: &OwnedOutput, blockchain_height: u64, adjusted_time: u64) -> bool {
    let unlock_time = if output.coinbase && output.unlock_time == 0 {
        output.height.saturating_add(COINBASE_UNLOCK_BLOCKS)
    } else {
        output.unlock_time
    };
    let spendtime_unlocked = if unlock_time < CRYPTONOTE_MAX_BLOCK_NUMBER {
        // get_blockchain_current_height() - 1 + DELTA_BLOCKS >= unlock_time
        blockchain_height
            .saturating_sub(1)
            .saturating_add(LOCKED_TX_ALLOWED_DELTA_BLOCKS)
            >= unlock_time
    } else {
        adjusted_time.saturating_add(LOCKED_TX_ALLOWED_DELTA_SECONDS) >= unlock_time
    };
    spendtime_unlocked && output.height.saturating_add(NORMAL_UNLOCK_BLOCKS) <= blockchain_height
}
