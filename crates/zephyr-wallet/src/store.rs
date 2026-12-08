//! Atomic JSON wallet state persistence.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ledger::BalanceTracker;
use crate::WalletError;

const WALLET_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct WalletFile {
    version: u32,
    tracker: BalanceTracker,
    /// Application state (chain history, subaddress labels), opaque here.
    #[serde(default)]
    metadata: serde_json::Value,
}

/// A wallet ledger bound to an on-disk state file.
#[derive(Debug)]
pub struct WalletStore {
    path: PathBuf,
    tracker: BalanceTracker,
    metadata: serde_json::Value,
}

impl WalletStore {
    /// Open an existing wallet file, or initialize an empty ledger.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, WalletError> {
        let path = path.into();
        let (tracker, metadata) = if path.exists() {
            let bytes = fs::read(&path)?;
            let file: WalletFile = serde_json::from_slice(&bytes)?;
            if file.version != WALLET_FORMAT_VERSION {
                return Err(WalletError::UnsupportedWalletVersion(file.version));
            }
            (file.tracker, file.metadata)
        } else {
            (BalanceTracker::new(), serde_json::Value::Null)
        };
        Ok(Self {
            path,
            tracker,
            metadata,
        })
    }

    /// Create a store around an existing in-memory tracker.
    #[must_use]
    pub fn from_tracker(path: impl Into<PathBuf>, tracker: BalanceTracker) -> Self {
        Self {
            path: path.into(),
            tracker,
            metadata: serde_json::Value::Null,
        }
    }

    /// Application metadata persisted beside the ledger.
    #[must_use]
    pub const fn metadata(&self) -> &serde_json::Value {
        &self.metadata
    }

    /// Replace the application metadata.
    pub fn set_metadata(&mut self, metadata: serde_json::Value) {
        self.metadata = metadata;
    }

    /// Path used by [`Self::store`].
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Access the current ledger.
    #[must_use]
    pub const fn tracker(&self) -> &BalanceTracker {
        &self.tracker
    }

    /// Mutably access the current ledger.
    pub fn tracker_mut(&mut self) -> &mut BalanceTracker {
        &mut self.tracker
    }

    /// Consume the store and return its ledger.
    #[must_use]
    pub fn into_tracker(self) -> BalanceTracker {
        self.tracker
    }

    /// Persist the complete ledger atomically. The temporary file is created
    /// beside the destination so rename cannot cross filesystems.
    pub fn store(&self) -> Result<(), WalletError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec(&WalletFile {
            version: WALLET_FORMAT_VERSION,
            tracker: self.tracker.clone(),
            metadata: self.metadata.clone(),
        })?;
        let temporary = self.path.with_extension("tmp");
        write_private(&temporary, &bytes)?;
        fs::rename(&temporary, &self.path)?;
        Ok(())
    }
}

/// Write a file readable only by its owner where the platform supports it:
/// the ledger holds transaction secret keys.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_round_trips_ledger_and_metadata() {
        let dir = std::env::temp_dir().join(format!("zephyr-store-{}", std::process::id()));
        let path = dir.join("wallet.json");
        let mut store = WalletStore::open(&path).unwrap();
        store.tracker_mut().record_tx_keys(
            zephyr_crypto::Hash([3; 32]),
            vec![zephyr_crypto::SecretKey([4; 32])],
        );
        store.set_metadata(serde_json::json!({"height": 7}));
        store.store().unwrap();
        let reopened = WalletStore::open(&path).unwrap();
        assert_eq!(reopened.metadata()["height"], 7);
        assert_eq!(
            reopened
                .tracker()
                .tx_keys(&zephyr_crypto::Hash([3; 32]))
                .unwrap()
                .len(),
            1
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        let _ = fs::remove_dir_all(dir);
    }
}
