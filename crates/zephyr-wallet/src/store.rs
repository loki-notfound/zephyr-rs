//! Atomic JSON wallet state persistence.
//!
//! The wallet file holds transaction secret keys and commitment masks, so it
//! is written owner-only (`0o600`) every time, through a uniquely named
//! temporary file created with `O_EXCL` beside the destination, then renamed
//! into place and made durable with a directory `fsync`. Symbolic links are
//! refused for the wallet path itself.
//!
//! [`WalletStore::open_encrypted`] seals the file with a passphrase
//! ([`crate::vault`], `Z3`); this is what `zephyr-wallet-rpc` uses by
//! default. [`WalletStore::open`] reads and writes plaintext JSON and is
//! kept for tests and explicitly opted in development wallets.

use std::fs;
use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ledger::BalanceTracker;
use crate::vault::{self, FilePurpose, KdfParams, SealingKey};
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
    /// Present for an encrypted wallet: every store seals the file.
    sealing: Option<SealingKey>,
    /// Whether an encrypted open found a legacy plaintext file.
    migrated: bool,
}

fn parse_wallet_file(bytes: &[u8]) -> Result<(BalanceTracker, serde_json::Value), WalletError> {
    let file: WalletFile = serde_json::from_slice(bytes)?;
    if file.version != WALLET_FORMAT_VERSION {
        return Err(WalletError::UnsupportedWalletVersion(file.version));
    }
    Ok((file.tracker, file.metadata))
}

impl WalletStore {
    /// Open an existing plaintext wallet file, or initialize an empty
    /// ledger that [`Self::store`] writes as plaintext JSON. An encrypted
    /// file is refused with [`WalletError::PassphraseRequired`].
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, WalletError> {
        let path = path.into();
        refuse_symlink(&path)?;
        let (tracker, metadata) = if path.exists() {
            let bytes = Zeroizing::new(fs::read(&path)?);
            if vault::is_sealed(&bytes) {
                return Err(WalletError::PassphraseRequired);
            }
            parse_wallet_file(&bytes)?
        } else {
            (BalanceTracker::new(), serde_json::Value::Null)
        };
        Ok(Self {
            path,
            tracker,
            metadata,
            sealing: None,
            migrated: false,
        })
    }

    /// Open (or create) a wallet file sealed with `passphrase`, using the
    /// production key derivation cost.
    ///
    /// A legacy plaintext file is read and flagged
    /// ([`Self::migrated_from_plaintext`]); the next [`Self::store`] seals
    /// it. A wrong passphrase or a modified file fails closed.
    pub fn open_encrypted(
        path: impl Into<PathBuf>,
        passphrase: &[u8],
    ) -> Result<Self, WalletError> {
        Self::open_encrypted_with(path, passphrase, KdfParams::DEFAULT)
    }

    /// [`Self::open_encrypted`] with explicit key derivation parameters for
    /// a new or migrated file. An existing sealed file keeps the parameters
    /// recorded in its header.
    pub fn open_encrypted_with(
        path: impl Into<PathBuf>,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<Self, WalletError> {
        let path = path.into();
        refuse_symlink(&path)?;
        let (tracker, metadata, sealing, migrated) = if path.exists() {
            let bytes = Zeroizing::new(fs::read(&path)?);
            if vault::is_sealed(&bytes) {
                let (plaintext, key) = vault::unseal(&bytes, passphrase, FilePurpose::WalletState)?;
                let (tracker, metadata) = parse_wallet_file(&plaintext)?;
                (tracker, metadata, key, false)
            } else {
                let (tracker, metadata) = parse_wallet_file(&bytes)?;
                (
                    tracker,
                    metadata,
                    SealingKey::derive(passphrase, params)?,
                    true,
                )
            }
        } else {
            (
                BalanceTracker::new(),
                serde_json::Value::Null,
                SealingKey::derive(passphrase, params)?,
                false,
            )
        };
        Ok(Self {
            path,
            tracker,
            metadata,
            sealing: Some(sealing),
            migrated,
        })
    }

    /// Create a plaintext store around an existing in-memory tracker.
    #[must_use]
    pub fn from_tracker(path: impl Into<PathBuf>, tracker: BalanceTracker) -> Self {
        Self {
            path: path.into(),
            tracker,
            metadata: serde_json::Value::Null,
            sealing: None,
            migrated: false,
        }
    }

    /// Whether [`Self::store`] seals the file.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.sealing.is_some()
    }

    /// Whether an encrypted open read a legacy plaintext file that the next
    /// [`Self::store`] will seal.
    #[must_use]
    pub const fn migrated_from_plaintext(&self) -> bool {
        self.migrated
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
        let bytes = Zeroizing::new(serde_json::to_vec(&WalletFile {
            version: WALLET_FORMAT_VERSION,
            tracker: self.tracker.clone(),
            metadata: self.metadata.clone(),
        })?);
        match &self.sealing {
            Some(key) => {
                let sealed = key.seal(&bytes, FilePurpose::WalletState)?;
                write_private_file(&self.path, &sealed)
            }
            None => write_private_file(&self.path, &bytes),
        }
    }
}

/// Atomically replace `path` with `bytes`, owner-only (`0o600`), through a
/// fresh `O_EXCL` temporary file beside it, a rename, and a directory
/// `fsync`. A symbolic link at `path` is refused. Used for the wallet state
/// file and for sealed keys files.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    refuse_symlink(path)?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    create_private_dir(&parent)?;
    let temporary = temporary_path(path)?;
    if let Err(error) = write_private(&temporary, bytes) {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    sync_dir(&parent);
    Ok(())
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

    const FAST: KdfParams = KdfParams {
        memory_kib: 256,
        iterations: 1,
        parallelism: 1,
    };

    const TX_SECRET: [u8; 32] = [0xC7; 32];

    fn tracker_with_secret() -> BalanceTracker {
        let mut tracker = BalanceTracker::new();
        tracker.record_tx_keys(
            zephyr_crypto::Hash([3; 32]),
            vec![zephyr_crypto::SecretKey(TX_SECRET)],
        );
        tracker
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// `Z3` (a, b): an encrypted wallet never writes secret material in
    /// plaintext, in hex or as a JSON byte array, and reopens with the
    /// right passphrase.
    #[test]
    fn z3_encrypted_store_hides_secrets_and_round_trips() {
        let dir = scratch("sealed");
        let path = dir.join("wallet.json");
        let mut store = WalletStore::open_encrypted_with(&path, b"correct horse", FAST).unwrap();
        assert!(store.is_encrypted());
        *store.tracker_mut() = tracker_with_secret();
        store.set_metadata(serde_json::json!({"height": 9}));
        store.store().unwrap();

        let on_disk = fs::read(&path).unwrap();
        assert!(vault::is_sealed(&on_disk));
        let hex_secret: String = TX_SECRET.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!contains(&on_disk, hex_secret.as_bytes()));
        assert!(!contains(&on_disk, b"199,199,199"));
        assert!(!contains(&on_disk, &TX_SECRET));
        assert!(!contains(&on_disk, b"height"));

        let reopened = WalletStore::open_encrypted(&path, b"correct horse").unwrap();
        assert_eq!(reopened.metadata()["height"], 9);
        assert_eq!(
            reopened
                .tracker()
                .tx_keys(&zephyr_crypto::Hash([3; 32]))
                .unwrap()[0]
                .0,
            TX_SECRET
        );
        // The plaintext opener refuses a sealed file instead of misreading it.
        assert!(matches!(
            WalletStore::open(&path),
            Err(WalletError::PassphraseRequired)
        ));
        let _ = fs::remove_dir_all(dir);
    }

    /// `Z3` (c): a wrong passphrase or a modified file fails closed and the
    /// file on disk is left untouched.
    #[test]
    fn z3_wrong_passphrase_or_tampering_fails_closed() {
        let dir = scratch("tamper");
        let path = dir.join("wallet.json");
        let mut store = WalletStore::open_encrypted_with(&path, b"pw", FAST).unwrap();
        *store.tracker_mut() = tracker_with_secret();
        store.store().unwrap();
        let original = fs::read(&path).unwrap();
        assert!(matches!(
            WalletStore::open_encrypted(&path, b"PW"),
            Err(WalletError::DecryptionFailed)
        ));
        let mut envelope: serde_json::Value = serde_json::from_slice(&original).unwrap();
        let nonce = envelope["nonce"].as_str().unwrap().to_owned();
        let flipped = if nonce.ends_with('0') { "1" } else { "0" };
        envelope["nonce"] = format!("{}{flipped}", &nonce[..nonce.len() - 1]).into();
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(
            WalletStore::open_encrypted(&path, b"pw"),
            Err(WalletError::DecryptionFailed)
        ));
        let mut envelope: serde_json::Value = serde_json::from_slice(&original).unwrap();
        envelope["purpose"] = "wallet-keys".into();
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(WalletStore::open_encrypted(&path, b"pw").is_err());
        let _ = fs::remove_dir_all(dir);
    }

    /// `Z3`: a legacy plaintext wallet opened with a passphrase is sealed by
    /// the next store.
    #[test]
    fn z3_plaintext_wallet_is_migrated_on_store() {
        let dir = scratch("migrate");
        let path = dir.join("wallet.json");
        let mut plain = WalletStore::open(&path).unwrap();
        *plain.tracker_mut() = tracker_with_secret();
        plain.store().unwrap();
        assert!(!vault::is_sealed(&fs::read(&path).unwrap()));
        let upgraded = WalletStore::open_encrypted_with(&path, b"pw", FAST).unwrap();
        assert!(upgraded.migrated_from_plaintext());
        upgraded.store().unwrap();
        assert!(vault::is_sealed(&fs::read(&path).unwrap()));
        let reopened = WalletStore::open_encrypted(&path, b"pw").unwrap();
        assert!(!reopened.migrated_from_plaintext());
        assert!(reopened
            .tracker()
            .tx_keys(&zephyr_crypto::Hash([3; 32]))
            .is_some());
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
