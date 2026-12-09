//! Authenticated encryption at rest for wallet key and state files (`Z3`).
//!
//! A sealed file is a versioned JSON envelope:
//!
//! ```json
//! {"format":"zephyr-rs-sealed","version":1,"purpose":"wallet-state",
//!  "kdf":{"algorithm":"argon2id","memory_kib":65536,"iterations":3,
//!         "parallelism":1,"salt":"<hex>"},
//!  "cipher":"xchacha20poly1305","nonce":"<hex>","ciphertext":"<hex>"}
//! ```
//!
//! The key is derived from the passphrase with Argon2id (version 0x13) and a
//! random 16 byte salt; the payload is sealed with XChaCha20-Poly1305 under
//! a random 24 byte nonce. The associated data binds the format, version,
//! file purpose, every KDF parameter, the salt, and the cipher name, so a
//! keys file cannot be swapped in for a state file (or the other way round)
//! and no header field can be edited without failing authentication. Key
//! material and decrypted payloads live in [`Zeroizing`] buffers.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::WalletError;

const FORMAT: &str = "zephyr-rs-sealed";
const VERSION: u32 = 1;
const KDF_ALGORITHM: &str = "argon2id";
const CIPHER: &str = "xchacha20poly1305";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// Upper bounds accepted when opening a file, so a tampered header cannot
/// make the wallet allocate or spin without limit before authentication.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ITERATIONS: u32 = 64;
const MAX_PARALLELISM: u32 = 16;

/// What a sealed file holds. The purpose is part of the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePurpose {
    /// Spend and view secret keys.
    WalletKeys,
    /// Ledger, transaction keys, and application state.
    WalletState,
}

impl FilePurpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::WalletKeys => "wallet-keys",
            Self::WalletState => "wallet-state",
        }
    }
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
}

impl KdfParams {
    /// Production cost: 64 MiB, three passes, one lane.
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 1,
    };

    fn argon2(self) -> Result<Argon2<'static>, WalletError> {
        if self.memory_kib > MAX_MEMORY_KIB
            || self.iterations > MAX_ITERATIONS
            || self.parallelism == 0
            || self.parallelism > MAX_PARALLELISM
        {
            return Err(WalletError::Sealed(
                "KDF parameters are out of range".to_owned(),
            ));
        }
        let params = Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|error| WalletError::Sealed(format!("KDF parameters: {error}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Serialize, Deserialize)]
struct KdfHeader {
    algorithm: String,
    #[serde(flatten)]
    params: KdfParams,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    purpose: String,
    kdf: KdfHeader,
    cipher: String,
    nonce: String,
    ciphertext: String,
}

/// A key derived from a passphrase, bound to its salt and parameters.
///
/// Deriving costs one Argon2id run; a store keeps the key so that later
/// saves only pay for encryption, each under a fresh random nonce.
pub struct SealingKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    salt: [u8; SALT_LEN],
    params: KdfParams,
}

impl core::fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealingKey")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl SealingKey {
    /// Derive a key from `passphrase` under a fresh random salt.
    pub fn derive(passphrase: &[u8], params: KdfParams) -> Result<Self, WalletError> {
        let mut salt = [0_u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self::derive_with_salt(passphrase, params, salt)
    }

    fn derive_with_salt(
        passphrase: &[u8],
        params: KdfParams,
        salt: [u8; SALT_LEN],
    ) -> Result<Self, WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::Sealed("the passphrase is empty".to_owned()));
        }
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        params
            .argon2()?
            .hash_password_into(passphrase, &salt, key.as_mut())
            .map_err(|error| WalletError::Sealed(format!("key derivation failed: {error}")))?;
        Ok(Self { key, salt, params })
    }

    /// Cost parameters of this key.
    #[must_use]
    pub const fn params(&self) -> KdfParams {
        self.params
    }

    /// Seal `plaintext` for `purpose` into envelope bytes.
    pub fn seal(&self, plaintext: &[u8], purpose: FilePurpose) -> Result<Vec<u8>, WalletError> {
        let mut nonce = [0_u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let aad = associated_data(purpose, self.params, &self.salt);
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| WalletError::Sealed("encryption failed".to_owned()))?;
        let envelope = Envelope {
            format: FORMAT.to_owned(),
            version: VERSION,
            purpose: purpose.as_str().to_owned(),
            kdf: KdfHeader {
                algorithm: KDF_ALGORITHM.to_owned(),
                params: self.params,
                salt: hex(&self.salt),
            },
            cipher: CIPHER.to_owned(),
            nonce: hex(&nonce),
            ciphertext: hex(&ciphertext),
        };
        Ok(serde_json::to_vec(&envelope)?)
    }
}

/// The associated data: every header field that is not the nonce or the
/// ciphertext, in a fixed order.
fn associated_data(purpose: FilePurpose, params: KdfParams, salt: &[u8]) -> Vec<u8> {
    format!(
        "{FORMAT}\n{VERSION}\n{}\n{KDF_ALGORITHM}\n19\n{}\n{}\n{}\n{}\n{CIPHER}",
        purpose.as_str(),
        params.memory_kib,
        params.iterations,
        params.parallelism,
        hex(salt)
    )
    .into_bytes()
}

/// Whether `bytes` look like a sealed envelope (of any purpose).
#[must_use]
pub fn is_sealed(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Probe {
        format: String,
    }
    serde_json::from_slice::<Probe>(bytes).is_ok_and(|probe| probe.format == FORMAT)
}

/// Seal `plaintext` for `purpose` with a key derived from `passphrase`.
pub fn seal(
    plaintext: &[u8],
    passphrase: &[u8],
    purpose: FilePurpose,
    params: KdfParams,
) -> Result<Vec<u8>, WalletError> {
    SealingKey::derive(passphrase, params)?.seal(plaintext, purpose)
}

/// Open an envelope sealed for `purpose`. Returns the plaintext and the
/// derived key, so the caller can reseal without another key derivation.
///
/// A wrong passphrase and any modified byte (header, nonce, or ciphertext)
/// fail closed with [`WalletError::DecryptionFailed`].
pub fn unseal(
    bytes: &[u8],
    passphrase: &[u8],
    purpose: FilePurpose,
) -> Result<(Zeroizing<Vec<u8>>, SealingKey), WalletError> {
    let envelope: Envelope = serde_json::from_slice(bytes)
        .map_err(|_| WalletError::Sealed("not a sealed wallet file".to_owned()))?;
    if envelope.format != FORMAT {
        return Err(WalletError::Sealed("not a sealed wallet file".to_owned()));
    }
    if envelope.version != VERSION {
        return Err(WalletError::UnsupportedWalletVersion(envelope.version));
    }
    if envelope.purpose != purpose.as_str() {
        return Err(WalletError::Sealed(format!(
            "file holds {}, expected {}",
            envelope.purpose,
            purpose.as_str()
        )));
    }
    if envelope.kdf.algorithm != KDF_ALGORITHM || envelope.cipher != CIPHER {
        return Err(WalletError::Sealed("unsupported KDF or cipher".to_owned()));
    }
    let salt: [u8; SALT_LEN] = unhex(&envelope.kdf.salt)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| WalletError::Sealed("invalid salt".to_owned()))?;
    let nonce: [u8; NONCE_LEN] = unhex(&envelope.nonce)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| WalletError::Sealed("invalid nonce".to_owned()))?;
    let ciphertext = unhex(&envelope.ciphertext)
        .ok_or_else(|| WalletError::Sealed("invalid ciphertext".to_owned()))?;
    let params = envelope.kdf.params;
    let key = SealingKey::derive_with_salt(passphrase, params, salt)?;
    let aad = associated_data(purpose, params, &salt);
    let cipher = XChaCha20Poly1305::new(key.key.as_ref().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| WalletError::DecryptionFailed)?;
    Ok((Zeroizing::new(plaintext), key))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    zephyr_primitives::decode_hex(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters keep the unit tests fast; production uses
    /// [`KdfParams::DEFAULT`].
    const FAST: KdfParams = KdfParams {
        memory_kib: 256,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn round_trip_and_purpose_binding() {
        let sealed = seal(b"secret payload", b"hunter2", FilePurpose::WalletKeys, FAST).unwrap();
        assert!(is_sealed(&sealed));
        assert!(!is_sealed(b"{\"version\":1}"));
        let (plain, key) = unseal(&sealed, b"hunter2", FilePurpose::WalletKeys).unwrap();
        assert_eq!(plain.as_slice(), b"secret payload");
        assert_eq!(key.params(), FAST);
        assert!(matches!(
            unseal(&sealed, b"hunter2", FilePurpose::WalletState),
            Err(WalletError::Sealed(_))
        ));
        // Resealing with the cached key uses a fresh nonce.
        let again = key
            .seal(b"secret payload", FilePurpose::WalletKeys)
            .unwrap();
        assert_ne!(again, sealed);
        assert_eq!(
            unseal(&again, b"hunter2", FilePurpose::WalletKeys)
                .unwrap()
                .0
                .as_slice(),
            b"secret payload"
        );
    }

    #[test]
    fn wrong_passphrase_and_tampering_fail_closed() {
        let sealed = seal(b"payload", b"right", FilePurpose::WalletState, FAST).unwrap();
        assert!(matches!(
            unseal(&sealed, b"wrong", FilePurpose::WalletState),
            Err(WalletError::DecryptionFailed)
        ));
        let mut envelope: serde_json::Value = serde_json::from_slice(&sealed).unwrap();

        // Flip one ciphertext nibble.
        let mut tampered = envelope.clone();
        let text = tampered["ciphertext"].as_str().unwrap().to_owned();
        let flipped = if text.starts_with('0') { "1" } else { "0" };
        tampered["ciphertext"] = format!("{flipped}{}", &text[1..]).into();
        let bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(matches!(
            unseal(&bytes, b"right", FilePurpose::WalletState),
            Err(WalletError::DecryptionFailed)
        ));

        // Edit an authenticated header field: the derived key changes and
        // the associated data no longer matches.
        envelope["kdf"]["iterations"] = 2.into();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            unseal(&bytes, b"right", FilePurpose::WalletState),
            Err(WalletError::DecryptionFailed)
        ));

        // Absurd costs are refused before any work is done.
        envelope["kdf"]["memory_kib"] = (MAX_MEMORY_KIB + 1).into();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            unseal(&bytes, b"right", FilePurpose::WalletState),
            Err(WalletError::Sealed(_))
        ));
        assert!(seal(b"x", b"", FilePurpose::WalletState, FAST).is_err());
    }
}
