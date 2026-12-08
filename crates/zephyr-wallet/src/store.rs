//! Atomic JSON wallet state persistence.
//!
//! The wallet file holds transaction secret keys and commitment masks, so it
//! is written owner-only (`0o600`) every time, through a uniquely named
//! temporary file created with `O_EXCL` beside the destination, then renamed
//! into place and made durable with a directory `fsync`. Symbolic links are
//! refused for the wallet path itself.

use std::fs;
use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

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
        refuse_symlink(&path)?;
        let (tracker, metadata) = if path.exists() {
            let bytes = Zeroizing::new(fs::read(&path)?);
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
        refuse_symlink(&self.path)?;
        let parent = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        create_private_dir(&parent)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&WalletFile {
            version: WALLET_FORMAT_VERSION,
            tracker: self.tracker.clone(),
            metadata: self.metadata.clone(),
        })?);
        let temporary = temporary_path(&self.path)?;
        if let Err(error) = write_private(&temporary, &bytes) {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        if let Err(error) = fs::rename(&temporary, &self.path) {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        sync_dir(&parent);
        Ok(())
    }
}

/// Refuse to read or replace a wallet path that is a symbolic link: a link
/// planted by another user would redirect the secrets elsewhere.
fn refuse_symlink(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wallet file must not be a symbolic link",
        )),
        _ => Ok(()),
    }
}

/// A fresh `<file name>.<random>.tmp` beside `path`. Appending (rather than
/// replacing the extension) means two wallets never share a temporary name
/// and a wallet named `*.tmp` is never truncated in place.
fn temporary_path(path: &Path) -> std::io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wallet path has no file name",
        )
    })?;
    let mut random = [0_u8; 8];
    OsRng.fill_bytes(&mut random);
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut file_name = name.to_os_string();
    file_name.push(format!(".{suffix}.tmp"));
    Ok(path.with_file_name(file_name))
}

/// Create missing wallet directories owner-only.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Make a completed rename durable. Best effort: not every platform can open
/// a directory for syncing.
fn sync_dir(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// Write a new file readable only by its owner: the ledger holds transaction
/// secret keys. `create_new` fails if anything (including a symbolic link)
/// already exists at `path`, so a stale or planted file can never be reused
/// with its old permissions; the mode is also set explicitly in case the
/// umask was stricter than needed or the platform ignored the creation mode.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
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

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zephyr-store-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp") && name.contains('.'))
            .collect()
    }

    /// `ZEPH-RS-20`: the temporary name is appended, random, and beside the
    /// wallet, so two wallets never collide and a wallet named `*.tmp` is
    /// never truncated in place; no temporary file is left behind.
    #[test]
    fn zeph_rs_20_temporary_names_never_collide() {
        let first = temporary_path(Path::new("/w/prod.json")).unwrap();
        let second = temporary_path(Path::new("/w/prod.wallet")).unwrap();
        let again = temporary_path(Path::new("/w/prod.json")).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, again);
        assert!(first.to_string_lossy().starts_with("/w/prod.json."));
        let tmp_named = temporary_path(Path::new("/w/wallet.tmp")).unwrap();
        assert_ne!(tmp_named, Path::new("/w/wallet.tmp"));

        let dir = scratch("tmpname");
        let path = dir.join("wallet.tmp");
        let mut store = WalletStore::open(&path).unwrap();
        store.set_metadata(serde_json::json!({"k": 1}));
        store.store().unwrap();
        store.store().unwrap();
        assert_eq!(WalletStore::open(&path).unwrap().metadata()["k"], 1);
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["wallet.tmp".to_owned()]);
        let _ = fs::remove_dir_all(dir);
    }

    /// `ZEPH-RS-20`: a wallet file that exists with loose permissions is
    /// rewritten owner-only, and new wallet directories are owner-only.
    #[cfg(unix)]
    #[test]
    fn zeph_rs_20_rewritten_wallets_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let path = dir.join("nested").join("wallet.json");
        let mut store = WalletStore::open(&path).unwrap();
        store.store().unwrap();
        let dir_mode = fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o077, 0);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        store.set_metadata(serde_json::json!({"k": 2}));
        store.store().unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(leftovers(path.parent().unwrap()).is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    /// `ZEPH-RS-20`: a symbolic link at the wallet path is refused for both
    /// reading and writing, so a planted link cannot redirect the secrets.
    #[cfg(unix)]
    #[test]
    fn zeph_rs_20_symlinked_wallet_paths_are_refused() {
        let dir = scratch("symlink");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("elsewhere.json");
        fs::write(&target, b"{}").unwrap();
        let link = dir.join("wallet.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(WalletStore::open(&link).is_err());
        let store = WalletStore::from_tracker(&link, BalanceTracker::new());
        assert!(store.store().is_err());
        assert_eq!(fs::read(&target).unwrap(), b"{}");
        let _ = fs::remove_dir_all(dir);
    }
}
