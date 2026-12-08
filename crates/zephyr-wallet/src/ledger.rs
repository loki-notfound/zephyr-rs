//! Per-asset UTXO balances, transfer history, and deterministic reorg rollback.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use zephyr_crypto::{Hash, KeyImage};
use zephyr_primitives::types::{Block, Transaction, TxIn};
use zephyr_primitives::Asset;

use crate::history::{TransferKind, TransferRecord};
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
    /// This wallet's own submitted transaction that spent the output, set
    /// when a pending spend confirms. A reorg that unconfirms it moves the
    /// spend back to pending instead of re-exposing the output.
    #[serde(default)]
    pub(crate) spent_by: Option<Hash>,
}

/// A spend this wallet submitted that is not confirmed on chain yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpend {
    /// Transaction that spends the key image.
    pub txid: Hash,
    /// Wallet height when the spend became pending (submission or reorg).
    pub since_height: u64,
}

/// Blocks a pending spend may stay unconfirmed before the wallet asks the
/// daemon whether the transaction still exists. Ten blocks is also the
/// `PRICING_RECORD_VALID_BLOCKS` window after which a conversion can never be
/// mined.
pub const PENDING_SPEND_EXPIRY_BLOCKS: u64 = 10;

/// What [`BalanceTracker::insert`] did with an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// A new output was recorded.
    Added,
    /// A smaller unspent output with the same one-time key was replaced.
    Replaced,
    /// The output was already known, or a duplicate one-time key that is
    /// spent or at least as large is already held (the "burning bug").
    Ignored,
}

/// A height indexed multi-asset UTXO ledger. Outputs are deduplicated by
/// transaction id and output index and by one-time public key, and key
/// images have constant-time lookup.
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
    /// Submitted but unconfirmed spends, kept apart from chain state so a
    /// reorg can never re-expose them and so they can expire.
    #[serde(default, with = "map_as_pairs")]
    pub(crate) pending_spends: HashMap<KeyImage, PendingSpend>,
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

    /// Record an owned output.
    ///
    /// Exact rescans of the same `(tx_hash, output_index)` are ignored. A
    /// second output with an already known one-time public key is handled
    /// like `wallet2`'s `m_pub_keys` check: if the known output is spent or
    /// holds at least as much, the new one is ignored (both share one key
    /// image, so only one can ever be spent); otherwise the larger new output
    /// replaces the smaller one. An output whose key image was already seen
    /// spent on chain is recorded as spent.
    pub fn insert(&mut self, output: OwnedOutput) -> InsertOutcome {
        self.tip_height = self.tip_height.max(output.height);
        let id = (output.tx_hash, output.output_index);
        if self.outputs.contains_key(&id) {
            return InsertOutcome::Ignored;
        }
        let duplicate = self
            .outputs
            .iter()
            .find(|(_, tracked)| tracked.output.public_key == output.public_key)
            .map(|(key, tracked)| (*key, tracked.spent_height.is_some(), tracked.output.amount));
        let outcome = match duplicate {
            Some((_, spent, amount)) if spent || amount >= output.amount => {
                return InsertOutcome::Ignored;
            }
            Some((key, _, _)) => {
                self.outputs.remove(&key);
                InsertOutcome::Replaced
            }
            None => InsertOutcome::Added,
        };
        let spent_height = output
            .key_image
            .and_then(|image| self.spent_key_images.get(&image).copied());
        self.outputs.insert(
            id,
            TrackedOutput {
                output,
                spent_height,
                spent_by: None,
            },
        );
        outcome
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
    ///
    /// A matching pending spend (one this wallet submitted) is cleared and
    /// remembered, so a reorg that unconfirms it puts it back to pending.
    pub fn confirm_spent_key_image(&mut self, key_image: KeyImage, height: u64) {
        let ours = self
            .pending_spends
            .remove(&key_image)
            .map(|pending| pending.txid);
        self.spent_key_images.insert(key_image, height);
        for tracked in self.outputs.values_mut() {
            if tracked.output.key_image == Some(key_image) {
                tracked.spent_height = Some(height);
                tracked.spent_by = ours;
            }
        }
        self.tip_height = self.tip_height.max(height);
    }

    /// Mark `key_image` as spent by the submitted, unconfirmed `txid`. The
    /// output stops counting toward balances and input selection until the
    /// spend confirms or expires.
    pub fn record_pending_spend(&mut self, key_image: KeyImage, txid: Hash, since_height: u64) {
        if self.spent_key_images.contains_key(&key_image) {
            return;
        }
        self.pending_spends
            .insert(key_image, PendingSpend { txid, since_height });
    }

    /// Submitted spends that are not confirmed yet.
    pub fn pending_spends(&self) -> impl Iterator<Item = (&KeyImage, &PendingSpend)> {
        self.pending_spends.iter()
    }

    /// Transactions with a pending spend unconfirmed for at least
    /// [`PENDING_SPEND_EXPIRY_BLOCKS`] at `blockchain_height`.
    #[must_use]
    pub fn stale_pending_txids(&self, blockchain_height: u64) -> Vec<Hash> {
        let mut txids: Vec<Hash> = self
            .pending_spends
            .values()
            .filter(|pending| {
                pending
                    .since_height
                    .saturating_add(PENDING_SPEND_EXPIRY_BLOCKS)
                    <= blockchain_height
            })
            .map(|pending| pending.txid)
            .collect();
        txids.sort_by_key(|txid| txid.0);
        txids.dedup();
        txids
    }

    /// Give up on a submitted transaction that never confirmed: release its
    /// key images and turn its pending history entries into `Failed`.
    /// Returns the number of released key images.
    pub fn fail_pending_transaction(&mut self, txid: &Hash) -> usize {
        let before = self.pending_spends.len();
        self.pending_spends
            .retain(|_, pending| pending.txid != *txid);
        for transfer in &mut self.transfers {
            if transfer.txid == *txid && transfer.kind == TransferKind::Pending {
                transfer.kind = TransferKind::Failed;
            }
        }
        before - self.pending_spends.len()
    }

    /// True when the output is spent on chain or by a pending transaction.
    #[must_use]
    pub fn is_spent(&self, output: &OwnedOutput) -> bool {
        self.outputs
            .get(&(output.tx_hash, output.output_index))
            .is_some_and(|tracked| tracked.spent_height.is_some())
            || output
                .key_image
                .is_some_and(|image| self.pending_spends.contains_key(&image))
    }

    /// Unspent outputs, excluding outputs held by pending spends.
    pub fn unspent_outputs(&self) -> impl Iterator<Item = &OwnedOutput> {
        self.outputs
            .values()
            .filter(|tracked| tracked.spent_height.is_none())
            .map(|tracked| &tracked.output)
            .filter(|output| {
                !output
                    .key_image
                    .is_some_and(|image| self.pending_spends.contains_key(&image))
            })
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
            // A transaction spending one key image twice is invalid; a daemon
            // serving one is ignored rather than trusted for either spend.
            let Some(key_images) = transaction_key_images(tx) else {
                continue;
            };
            // Per-transaction parse or derivation problems mean "nothing
            // owned here", never a halted refresh.
            if let Ok(candidate) = ScannableTransaction::from_transaction(tx) {
                for output in scanner
                    .scan_transaction(&candidate, height)
                    .unwrap_or_default()
                {
                    if self.insert(output) != InsertOutcome::Ignored {
                        discovered += 1;
                    }
                }
            }
            for image in key_images {
                if self.spent_key_images.contains_key(&image) {
                    continue;
                }
                self.confirm_spent_key_image(image, height);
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
        let mut unconfirmed = Vec::new();
        for tracked in &mut self.outputs.values_mut() {
            if tracked
                .spent_height
                .is_some_and(|height| height > new_height)
            {
                tracked.spent_height = None;
                // `detach_blockchain` marks the output unspent. When the
                // spend was our own submission it is back in the pool (or
                // will expire), so the output stays locked as pending.
                if let (Some(txid), Some(image)) =
                    (tracked.spent_by.take(), tracked.output.key_image)
                {
                    unconfirmed.push((image, txid));
                }
            }
        }
        let reverted: HashSet<Hash> = unconfirmed.iter().map(|(_, txid)| *txid).collect();
        for (image, txid) in unconfirmed {
            self.pending_spends.insert(
                image,
                PendingSpend {
                    txid,
                    since_height: new_height,
                },
            );
        }
        self.spent_key_images
            .retain(|_, height| *height <= new_height);
        // Outgoing records of our own unconfirmed spends keep their
        // destinations and become pending again; everything else above the
        // new tip is forgotten, as `m_confirmed_txs` entries are erased.
        self.transfers.retain(|transfer| {
            transfer.height == 0
                || transfer.height <= new_height
                || (transfer.kind == TransferKind::Out && reverted.contains(&transfer.txid))
        });
        for transfer in &mut self.transfers {
            if reverted.contains(&transfer.txid) && transfer.kind == TransferKind::Out {
                transfer.kind = TransferKind::Pending;
                transfer.height = 0;
            }
        }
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
        for output in self.unspent_outputs() {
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
            .unspent_outputs()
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

    /// Add or replace a transfer history record.
    ///
    /// Records are keyed by transaction id, category, asset, and subaddress:
    /// one transaction paying two subaddresses (or two assets) of this wallet
    /// keeps one entry per destination instead of the last overwriting the
    /// rest. A rescan of the same transaction replaces its entries in place.
    pub fn record_transfer(&mut self, transfer: TransferRecord) {
        if let Some(existing) = self.transfers.iter_mut().find(|existing| {
            existing.txid == transfer.txid
                && existing.kind == transfer.kind
                && existing.asset == transfer.asset
                && existing.subaddr_index == transfer.subaddr_index
        }) {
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

/// Key images spent by `tx`, or `None` when one key image appears twice (an
/// invalid transaction no honest daemon serves).
#[must_use]
pub fn transaction_key_images(tx: &Transaction) -> Option<Vec<KeyImage>> {
    let mut seen = HashSet::new();
    let mut images = Vec::new();
    for input in &tx.prefix.vin {
        if let TxIn::Key { k_image, .. } = input {
            let image = KeyImage(*k_image);
            if !seen.insert(image) {
                return None;
            }
            images.push(image);
        }
    }
    Some(images)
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
