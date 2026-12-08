//! CryptoNote cryptographic primitives used by Zephyr.
//!
//! All scalar and point operations follow the C++ reference in
//! `../reference/zephyr/src/crypto/`. Hash-to-point key images and RingCT v2
//! amount decryption follow `crypto-ops.c` and `ringct/rctOps.cpp`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bulletproofs_plus;
pub mod clsag;
mod field;
pub mod pedersen;
pub mod ringct;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zephyr_primitives::codec::Writer;
use zephyr_primitives::{Network, Reader};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// CryptoNote base58 alphabet.
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Encoded sizes for 0 through 8 byte blocks.
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
/// Full block size in bytes.
const FULL_BLOCK_SIZE: usize = 8;
/// Full encoded block size in characters.
const FULL_ENCODED_BLOCK_SIZE: usize = 11;
/// Address checksum size in bytes.
const ADDRESS_CHECKSUM_SIZE: usize = 4;
/// Legacy subaddress hash domain separator, including the trailing NUL.
const SUBADDRESS_KEY: &[u8; 8] = b"SubAddr\0";
/// View tag hash domain separator.
const VIEW_TAG_KEY: &[u8; 8] = b"view_tag";

/// Errors returned by crypto helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// A public key is not a valid Ed25519 point.
    #[error("invalid Ed25519 point")]
    InvalidPoint,
    /// A secret key is not a canonical scalar.
    #[error("secret key is not a canonical scalar")]
    InvalidSecretKey,
    /// A base58 string is malformed.
    #[error("invalid base58")]
    InvalidBase58,
    /// An address checksum did not match.
    #[error("invalid address checksum")]
    InvalidChecksum,
    /// An address prefix is unknown.
    #[error("unknown address prefix")]
    UnknownAddressPrefix,
    /// The address body has the wrong length.
    #[error("invalid address length")]
    InvalidAddressLength,
    /// Hex decoding failed.
    #[error("invalid hex")]
    InvalidHex,
}

/// A 32 byte hash digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Hash(pub [u8; 32]);

/// A 32 byte secret scalar. The bytes are zeroed when the value is dropped,
/// and equality is evaluated in constant time.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub [u8; 32]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretKey {}

impl core::hash::Hash for SecretKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// A 32 byte Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct PublicKey(pub [u8; 32]);

/// A 32 byte key image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct KeyImage(pub [u8; 32]);

/// A 32 byte transaction key derivation, the ECDH shared secret `8 * r * A`.
///
/// Anyone holding a derivation can recognise and decrypt the output it was
/// computed for, so it is treated like a secret: it is not `Copy`, it is
/// zeroed when dropped, `Debug` redacts it, and equality is constant time.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyDerivation(pub [u8; 32]);

impl core::fmt::Debug for KeyDerivation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyDerivation(<redacted>)")
    }
}

impl PartialEq for KeyDerivation {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for KeyDerivation {}

impl core::hash::Hash for KeyDerivation {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// A 1 byte output view tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ViewTag(pub u8);

impl SecretKey {
    /// Build a secret key from raw bytes, rejecting non-canonical scalars.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        Scalar::from_canonical_bytes(bytes)
            .into_option()
            .map(|_| Self(bytes))
            .ok_or(CryptoError::InvalidSecretKey)
    }

    /// Return the raw bytes.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Convert to a Dalek scalar. Construction already validated canonicality.
    ///
    /// Dalek types never cross the public API: callers outside this crate
    /// use [`SecretKey`] and [`PublicKey`] exclusively.
    pub(crate) fn to_scalar(&self) -> Scalar {
        Scalar::from_bytes_mod_order(self.0)
    }
}

impl PublicKey {
    /// Parse a compressed Ed25519 point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        CompressedEdwardsY(bytes)
            .decompress()
            .map(|_| Self(bytes))
            .ok_or(CryptoError::InvalidPoint)
    }

    /// Return the raw bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Convert to a Dalek Edwards point.
    pub(crate) fn to_point(self) -> Result<EdwardsPoint, CryptoError> {
        CompressedEdwardsY(self.0)
            .decompress()
            .ok_or(CryptoError::InvalidPoint)
    }
}

/// `crypto::check_key`: true when `key` is a canonical encoding of a point on
/// the curve.
///
/// Monero's `ge_frombytes_vartime` rejects a `y` coordinate that is not
/// reduced modulo `p` and the negative zero `x`; Dalek's `decompress` accepts
/// both. Re-compressing the decoded point and comparing it with the input
/// reproduces the C++ rule exactly.
#[must_use]
pub fn check_key(key: &PublicKey) -> bool {
    CompressedEdwardsY(key.0)
        .decompress()
        .is_some_and(|point| point.compress().to_bytes() == key.0)
}

impl Hash {
    /// Return the raw bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Compute `secret * G`, matching `secret_key_to_public_key`.
pub fn public_key_from_secret(secret: &SecretKey) -> PublicKey {
    let point = ED25519_BASEPOINT_TABLE * &secret.to_scalar();
    PublicKey(point.compress().to_bytes())
}

/// Compute `8 * secret * public`, matching `generate_key_derivation`.
///
/// The C++ function returns false if the public key is not a valid point.
pub fn key_derivation(
    public: &PublicKey,
    secret: &SecretKey,
) -> Result<KeyDerivation, CryptoError> {
    let point = public.to_point()?;
    let shared = secret.to_scalar() * point;
    Ok(KeyDerivation(
        shared.mul_by_cofactor().compress().to_bytes(),
    ))
}

/// Hash a derivation and output index into a scalar, matching
/// `derivation_to_scalar`.
/// Public callers use [`derivation_to_secret_key`] instead.
#[must_use]
pub(crate) fn derivation_to_scalar(derivation: &KeyDerivation, output_index: u64) -> Scalar {
    let mut hasher = Keccak256::new();
    hasher.update(derivation.0);
    let mut writer = Writer::new();
    writer.write_varint(output_index);
    hasher.update(writer.as_slice());
    Scalar::from_bytes_mod_order(hasher.finalize().into())
}

/// Derive a one-time output key, matching `derive_public_key`.
pub fn derive_public_key(
    derivation: &KeyDerivation,
    output_index: u64,
    base: &PublicKey,
) -> Result<PublicKey, CryptoError> {
    let base = base.to_point()?;
    let scalar = derivation_to_scalar(derivation, output_index);
    let point = (ED25519_BASEPOINT_TABLE * &scalar) + base;
    Ok(PublicKey(point.compress().to_bytes()))
}

/// Recover the candidate spend public key `P - Hs(derivation || index)G`.
/// A wallet can use this as a constant-time subaddress lookup key.
pub fn spend_key_for_output(
    derivation: &KeyDerivation,
    output_index: u64,
    output_key: &PublicKey,
) -> Result<PublicKey, CryptoError> {
    let scalar = derivation_to_scalar(derivation, output_index);
    let point = output_key.to_point()? - (ED25519_BASEPOINT_TABLE * &scalar);
    Ok(PublicKey(point.compress().to_bytes()))
}

/// Derive a one-time secret key, matching `derive_secret_key`.
#[must_use]
pub fn derive_secret_key(
    derivation: &KeyDerivation,
    output_index: u64,
    base: &SecretKey,
) -> SecretKey {
    let scalar = derivation_to_scalar(derivation, output_index);
    SecretKey((base.to_scalar() + scalar).to_bytes())
}

/// Add two secret scalars modulo the Ed25519 group order.
#[must_use]
pub fn add_secret_keys(left: &SecretKey, right: &SecretKey) -> SecretKey {
    SecretKey((left.to_scalar() + right.to_scalar()).to_bytes())
}

/// Reduce `H(derivation || output_index)` to a secret scalar, matching
/// `derivation_to_scalar` followed by `sc2rct`.
#[must_use]
pub fn derivation_to_secret_key(derivation: &KeyDerivation, output_index: u64) -> SecretKey {
    SecretKey(derivation_to_scalar(derivation, output_index).to_bytes())
}

/// Compute `8 * ge_fromfe_frombytes_vartime(cn_fast_hash(public))`, the
/// CryptoNote `H_p` hash-to-point function.
pub fn hash_to_point(public: &PublicKey) -> Result<PublicKey, CryptoError> {
    let hash = Keccak256::digest(public.0);
    let point = field::from_fe_bytes(&hash.into()).to_bytes();
    let point = CompressedEdwardsY(point)
        .decompress()
        .ok_or(CryptoError::InvalidPoint)?;
    Ok(PublicKey(point.mul_by_cofactor().compress().to_bytes()))
}

/// Compute the key image `I = x * H_p(P)`, matching `generate_key_image`.
pub fn generate_key_image(public: &PublicKey, secret: &SecretKey) -> Result<KeyImage, CryptoError> {
    let hashed = hash_to_point(public)?;
    let point = hashed.to_point()?;
    let image = secret.to_scalar() * point;
    Ok(KeyImage(image.compress().to_bytes()))
}

/// Compute a view tag, matching `derive_view_tag`.
#[must_use]
pub fn derive_view_tag(derivation: &KeyDerivation, output_index: u64) -> ViewTag {
    let mut hasher = Keccak256::new();
    hasher.update(VIEW_TAG_KEY);
    hasher.update(derivation.0);
    let mut writer = Writer::new();
    writer.write_varint(output_index);
    hasher.update(writer.as_slice());
    let digest = hasher.finalize();
    ViewTag(digest[0])
}

/// Hash to a scalar using Keccak-256 followed by reduction mod L.
#[must_use]
pub fn hash_to_scalar(data: &[u8]) -> SecretKey {
    let digest = Keccak256::digest(data);
    SecretKey(Scalar::from_bytes_mod_order(digest.into()).to_bytes())
}

/// A decoded RingCT v2 ECDH tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdhDecoded {
    /// Commitment mask scalar `a` in `C = aG + bH`.
    pub mask: SecretKey,
    /// Plaintext amount `b` in atomic units.
    pub amount: u64,
}

/// `genAmountEncodingFactor`: `cn_fast_hash("amount" || shared_secret)`.
#[must_use]
pub fn amount_encoding_factor(shared_secret: &SecretKey) -> Hash {
    let mut data = Zeroizing::new([0_u8; 38]);
    data[..6].copy_from_slice(b"amount");
    data[6..].copy_from_slice(&shared_secret.0);
    Hash(Keccak256::digest(data.as_slice()).into())
}

/// `genCommitmentMask`: `H_s("commitment_mask" || shared_secret)`.
#[must_use]
pub fn commitment_mask(shared_secret: &SecretKey) -> SecretKey {
    let mut data = Zeroizing::new([0_u8; 15 + 32]);
    data[..15].copy_from_slice(b"commitment_mask");
    data[15..].copy_from_slice(&shared_secret.0);
    hash_to_scalar(data.as_slice())
}

/// Decode a RingCT v2 eight byte encrypted amount, matching `ecdhDecode` for
/// Bulletproof v2, CLSAG, and Bulletproof+ outputs.
#[must_use]
pub fn decode_ecdh_v2(masked_amount: [u8; 8], shared_secret: &SecretKey) -> EcdhDecoded {
    let factor = amount_encoding_factor(shared_secret);
    let mut amount = masked_amount;
    for (index, byte) in amount.iter_mut().enumerate() {
        *byte ^= factor.0[index];
    }
    EcdhDecoded {
        mask: commitment_mask(shared_secret),
        amount: u64::from_le_bytes(amount),
    }
}

/// Compute `secret * public`, matching `rct::scalarmultKey`. Used for the
/// subaddress transaction public key `R = r * D`.
pub fn scalar_mult_key(public: &PublicKey, secret: &SecretKey) -> Result<PublicKey, CryptoError> {
    let point = secret.to_scalar() * public.to_point()?;
    Ok(PublicKey(point.compress().to_bytes()))
}

/// True when the point decodes and lies in the prime-order subgroup,
/// matching `rct::isInMainSubgroup`.
#[must_use]
pub fn is_in_main_subgroup(public: &PublicKey) -> bool {
    public.to_point().is_ok_and(|point| point.is_torsion_free())
}

/// `config::HASH_KEY_ENCRYPTED_PAYMENT_ID`.
pub const HASH_KEY_ENCRYPTED_PAYMENT_ID: u8 = 0x8d;

/// XOR an 8 byte payment id with `cn_fast_hash(derivation || 0x8d)`, matching
/// `device_default::encrypt_payment_id`. The operation is its own inverse.
pub fn encrypt_payment_id(
    payment_id: [u8; 8],
    public: &PublicKey,
    secret: &SecretKey,
) -> Result<[u8; 8], CryptoError> {
    let derivation = key_derivation(public, secret)?;
    let mut data = [0_u8; 33];
    data[..32].copy_from_slice(&derivation.0);
    data[32] = HASH_KEY_ENCRYPTED_PAYMENT_ID;
    let hash = Keccak256::digest(data);
    let mut out = payment_id;
    for (index, byte) in out.iter_mut().enumerate() {
        *byte ^= hash[index];
    }
    Ok(out)
}

/// Generate a uniformly random, canonically reduced secret scalar.
#[must_use]
pub fn random_secret_key() -> SecretKey {
    let mut wide = Zeroizing::new([0_u8; 64]);
    OsRng.fill_bytes(wide.as_mut_slice());
    SecretKey(Scalar::from_bytes_mod_order_wide(&wide).to_bytes())
}

/// Encrypt a RingCT v2 amount with the shared secret used for an output.
#[must_use]
pub fn encode_ecdh_v2(amount: u64, shared_secret: &SecretKey) -> [u8; 8] {
    let factor = amount_encoding_factor(shared_secret);
    let mut encoded = amount.to_le_bytes();
    for (index, byte) in encoded.iter_mut().enumerate() {
        *byte ^= factor.0[index];
    }
    encoded
}

/// Derive the subaddress secret scalar `m`, matching
/// `device_default::get_subaddress_secret_key`.
#[must_use]
pub fn subaddress_secret_key(view_secret: &SecretKey, major: u32, minor: u32) -> SecretKey {
    // The view secret is hashed from a stack buffer that is wiped afterwards,
    // so building thousands of lookahead subaddresses leaves no copies of it.
    let mut data = Zeroizing::new([0_u8; 8 + 32 + 8]);
    data[..8].copy_from_slice(SUBADDRESS_KEY);
    data[8..40].copy_from_slice(&view_secret.0);
    data[40..44].copy_from_slice(&major.to_le_bytes());
    data[44..].copy_from_slice(&minor.to_le_bytes());
    hash_to_scalar(data.as_slice())
}

/// Derive subaddress public keys `(D, C)`, matching
/// `device_default::get_subaddress`.
///
/// Index `(0, 0)` is the primary address `(B, a * G)`, exactly like the C++
/// `index.is_zero()` branch: no `SubAddr` tweak is applied. An invalid spend
/// public key is an error; it is never replaced by the identity point (which
/// would yield subaddresses spendable with the view key alone).
pub fn subaddress_public_keys(
    spend_public: &PublicKey,
    view_secret: &SecretKey,
    major: u32,
    minor: u32,
) -> Result<(PublicKey, PublicKey), CryptoError> {
    let spend_point = spend_public.to_point()?;
    if (major, minor) == (0, 0) {
        return Ok((*spend_public, public_key_from_secret(view_secret)));
    }
    let m = subaddress_secret_key(view_secret, major, minor);
    let m_point = ED25519_BASEPOINT_TABLE * &m.to_scalar();
    let d_point = spend_point + m_point;
    let c_point = view_secret.to_scalar() * d_point;
    Ok((
        PublicKey(d_point.compress().to_bytes()),
        PublicKey(c_point.compress().to_bytes()),
    ))
}

/// A decoded Zephyr address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    /// Network encoded by the prefix.
    pub network: Network,
    /// Address flavor.
    pub kind: AddressKind,
    /// Spend public key.
    pub spend: PublicKey,
    /// View public key.
    pub view: PublicKey,
    /// Eight byte payment identifier for integrated addresses.
    pub payment_id: Option<[u8; 8]>,
}

/// Address flavor selected by the varint prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressKind {
    /// Standard address.
    Standard,
    /// Integrated address with an eight byte payment id.
    Integrated,
    /// Subaddress.
    Subaddress,
}

impl Address {
    /// Encode the address using the reference base58 scheme.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut payload = Writer::new();
        let prefix = match self.kind {
            AddressKind::Standard => self.network.config().address_prefix,
            AddressKind::Integrated => self.network.config().integrated_address_prefix,
            AddressKind::Subaddress => self.network.config().subaddress_prefix,
        };
        payload.write_varint(prefix);
        payload.write_bytes(&self.spend.0);
        payload.write_bytes(&self.view.0);
        if let Some(payment_id) = self.payment_id {
            payload.write_bytes(&payment_id);
        }
        let checksum = Keccak256::digest(payload.as_slice());
        payload.write_bytes(&checksum[..ADDRESS_CHECKSUM_SIZE]);
        base58_encode(payload.as_slice())
    }

    /// Decode a textual address.
    pub fn decode(value: &str) -> Result<Self, CryptoError> {
        let decoded = base58_decode(value)?;
        if decoded.len() < ADDRESS_CHECKSUM_SIZE + 1 {
            return Err(CryptoError::InvalidAddressLength);
        }
        let (body, checksum) = decoded.split_at(decoded.len() - ADDRESS_CHECKSUM_SIZE);
        let expected = Keccak256::digest(body);
        if expected[..ADDRESS_CHECKSUM_SIZE] != *checksum {
            return Err(CryptoError::InvalidChecksum);
        }
        let mut reader = Reader::new(body);
        let prefix = reader
            .read_varint()
            .map_err(|_| CryptoError::InvalidAddressLength)?;
        let (network, kind) = prefix_to_kind(prefix)?;
        let spend = PublicKey(
            reader
                .read_array::<32>()
                .map_err(|_| CryptoError::InvalidAddressLength)?,
        );
        let view = PublicKey(
            reader
                .read_array::<32>()
                .map_err(|_| CryptoError::InvalidAddressLength)?,
        );
        let payment_id = if kind == AddressKind::Integrated {
            Some(
                reader
                    .read_array::<8>()
                    .map_err(|_| CryptoError::InvalidAddressLength)?,
            )
        } else {
            None
        };
        reader
            .finish()
            .map_err(|_| CryptoError::InvalidAddressLength)?;
        // get_account_address_from_str: both keys must pass check_key.
        if !check_key(&spend) || !check_key(&view) {
            return Err(CryptoError::InvalidPoint);
        }
        Ok(Self {
            network,
            kind,
            spend,
            view,
            payment_id,
        })
    }
}

fn prefix_to_kind(prefix: u64) -> Result<(Network, AddressKind), CryptoError> {
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Stagenet,
        Network::Fakechain,
    ] {
        let config = network.config();
        if prefix == config.address_prefix {
            return Ok((network, AddressKind::Standard));
        }
        if prefix == config.integrated_address_prefix {
            return Ok((network, AddressKind::Integrated));
        }
        if prefix == config.subaddress_prefix {
            return Ok((network, AddressKind::Subaddress));
        }
    }
    Err(CryptoError::UnknownAddressPrefix)
}

/// Base58 encode using the CryptoNote block scheme.
#[must_use]
pub fn base58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let full_blocks = data.len() / FULL_BLOCK_SIZE;
    let last_size = data.len() % FULL_BLOCK_SIZE;
    let size = full_blocks * FULL_ENCODED_BLOCK_SIZE + ENCODED_BLOCK_SIZES[last_size];
    let mut out = vec![ALPHABET[0]; size];
    for block in 0..full_blocks {
        encode_block(
            &data[block * FULL_BLOCK_SIZE..(block + 1) * FULL_BLOCK_SIZE],
            &mut out[block * FULL_ENCODED_BLOCK_SIZE..(block + 1) * FULL_ENCODED_BLOCK_SIZE],
        );
    }
    if last_size > 0 {
        let start = full_blocks * FULL_ENCODED_BLOCK_SIZE;
        encode_block(
            &data[full_blocks * FULL_BLOCK_SIZE..],
            &mut out[start..start + ENCODED_BLOCK_SIZES[last_size]],
        );
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Base58 decode using the CryptoNote block scheme.
pub fn base58_decode(value: &str) -> Result<Vec<u8>, CryptoError> {
    let input = value.as_bytes();
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let full_blocks = input.len() / FULL_ENCODED_BLOCK_SIZE;
    let last_size = input.len() % FULL_ENCODED_BLOCK_SIZE;
    let last_decoded = decoded_block_size(last_size)?;
    let mut out = vec![0_u8; full_blocks * FULL_BLOCK_SIZE + last_decoded];
    for block in 0..full_blocks {
        decode_block(
            &input[block * FULL_ENCODED_BLOCK_SIZE..(block + 1) * FULL_ENCODED_BLOCK_SIZE],
            &mut out[block * FULL_BLOCK_SIZE..(block + 1) * FULL_BLOCK_SIZE],
        )?;
    }
    if last_size > 0 {
        let start = full_blocks * FULL_BLOCK_SIZE;
        decode_block(
            &input[full_blocks * FULL_ENCODED_BLOCK_SIZE..],
            &mut out[start..],
        )?;
    }
    Ok(out)
}

fn decoded_block_size(encoded_size: usize) -> Result<usize, CryptoError> {
    ENCODED_BLOCK_SIZES
        .iter()
        .position(|size| *size == encoded_size)
        .ok_or(CryptoError::InvalidBase58)
}

fn encode_block(block: &[u8], out: &mut [u8]) {
    let mut number = 0_u64;
    for byte in block {
        number = (number << 8) | u64::from(*byte);
    }
    let mut index = out.len();
    while number > 0 {
        index -= 1;
        out[index] = ALPHABET[(number % 58) as usize];
        number /= 58;
    }
}

fn decode_block(block: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let mut number = 0_u64;
    let mut order = 1_u64;
    for byte in block.iter().rev() {
        let digit = ALPHABET
            .iter()
            .position(|candidate| candidate == byte)
            .ok_or(CryptoError::InvalidBase58)? as u64;
        let product = digit.checked_mul(order).ok_or(CryptoError::InvalidBase58)?;
        number = number
            .checked_add(product)
            .ok_or(CryptoError::InvalidBase58)?;
        order = order.wrapping_mul(58);
    }
    if out.len() < FULL_BLOCK_SIZE && (1_u64 << (8 * out.len())) <= number {
        return Err(CryptoError::InvalidBase58);
    }
    let bytes = number.to_be_bytes();
    out.copy_from_slice(&bytes[FULL_BLOCK_SIZE - out.len()..]);
    Ok(())
}

/// Encode bytes as lower-case hex.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use core::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decode a lower-case or upper-case hex string.
///
/// Decoding is strict: an odd length or any character outside `[0-9a-fA-F]`
/// (including a `+` sign) is rejected.
pub fn from_hex(value: &str) -> Result<Vec<u8>, CryptoError> {
    zephyr_primitives::decode_hex(value).ok_or(CryptoError::InvalidHex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fromfe_matches_reference() {
        let public = PublicKey(
            from_hex("96f8439c70fb854d2290a0c5efd01b36da9931454d2fc5191f7bf39b260f6bf6")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let hash = Keccak256::digest(public.0);
        let fromfe = field::from_fe_bytes(&hash.into()).to_bytes();
        assert_eq!(
            to_hex(&fromfe),
            "30a79d74d887f042ea6342458b29d00ea5d432053edae5437de192439f8ab2a0"
        );
        assert_eq!(
            to_hex(&hash_to_point(&public).unwrap().0),
            "0674dfb94311974465d667bc80682fce686d00e38e71c9c99c10c5390854b37a"
        );
    }
}
