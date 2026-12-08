//! Incoming and outgoing wallet transfer history.

use serde::{Deserialize, Serialize};
use zephyr_crypto::Hash;
use zephyr_primitives::Asset;

/// Wallet transfer category used by the RPC history methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferKind {
    /// Miner reward.
    Block,
    /// Confirmed incoming transfer.
    In,
    /// Confirmed outgoing transfer.
    Out,
    /// Locally created, not yet confirmed transaction.
    Pending,
    /// Failed transaction.
    Failed,
    /// Transaction observed in the daemon pool.
    Pool,
}

/// One destination recorded with an outgoing transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferDestination {
    /// Destination amount in atomic units.
    pub amount: u64,
    /// Encoded destination address.
    pub address: String,
}

/// A persisted transfer history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    /// Transaction id.
    pub txid: Hash,
    /// Payment id, encoded as hexadecimal when present.
    pub payment_id: String,
    /// Transferred asset.
    pub asset: Asset,
    /// Confirmation height, or zero while pending.
    pub height: u64,
    /// Observation or confirmation timestamp.
    pub timestamp: u64,
    /// Total amount in atomic units.
    pub amount: u64,
    /// Per-destination amounts when available.
    pub amounts: Vec<u64>,
    /// Network fee in atomic units.
    pub fee: u64,
    /// User supplied note.
    pub note: String,
    /// Outgoing destinations.
    pub destinations: Vec<TransferDestination>,
    /// History category.
    pub kind: TransferKind,
    /// Transaction unlock time.
    pub unlock_time: u64,
    /// Whether the transfer is still locked.
    pub locked: bool,
    /// Primary subaddress associated with the transfer.
    pub subaddr_index: (u32, u32),
    /// All subaddresses associated with the transfer.
    pub subaddr_indices: Vec<(u32, u32)>,
    /// Address associated with an incoming transfer.
    pub address: String,
    /// Whether a daemon reported a double spend.
    pub double_spend_seen: bool,
}

impl TransferRecord {
    /// RPC category string.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self.kind {
            TransferKind::Block => "block",
            TransferKind::In => "in",
            TransferKind::Out => "out",
            TransferKind::Pending => "pending",
            TransferKind::Failed => "failed",
            TransferKind::Pool => "pool",
        }
    }
}
