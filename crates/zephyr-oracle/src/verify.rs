//! RSA-512 PKCS#1 v1.5 SHA-256 signature verification.
//!
//! The C++ reference calls OpenSSL `EVP_DigestVerify` with the oracle public
//! key and the canonical JSON payload. Standard RSA crates often refuse 512 bit
//! keys, so this module implements the verification from first principles: a
//! clean big unsigned integer with schoolbook multiplication and square and
//! multiply modular exponentiation, a minimal DER/PEM public key parser, and a
//! strict RFC 8017 EMSA-PKCS1-v1.5 padding check with zero Bleichenbacher
//! slack.
//!
//! Verification operates only on public data, so the exponentiation does not
//! need to defend against secret dependent timing. The padding check is
//! deliberately strict: the recovered encoding must equal the expected encoding
//! byte for byte.

use std::cmp::Ordering;

use sha2::{Digest, Sha256};

use crate::OracleError;

/// Length of the RSA-512 signature in bytes.
const SIGNATURE_LEN: usize = 64;

/// ASN.1 DER `DigestInfo` prefix for SHA-256, from RFC 8017 section 9.2.
const DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Minimum padding string length required by RFC 8017 for signature schemes.
const MIN_PS_LEN: usize = 8;

/// Parse and verify helpers fail with a description that maps onto
/// [`OracleError::InvalidPublicKey`].
fn invalid_key(message: impl Into<String>) -> OracleError {
    OracleError::InvalidPublicKey(message.into())
}

// ---------------------------------------------------------------------------
// Big unsigned integer
// ---------------------------------------------------------------------------

/// A little endian, normalised, arbitrary precision unsigned integer stored as
/// 64 bit limbs. Zero is represented by a single zero limb.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: vec![0] }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        for chunk in bytes.rchunks(8) {
            let mut limb = 0_u64;
            for (index, byte) in chunk.iter().enumerate() {
                limb |= u64::from(*byte) << (8 * (chunk.len() - 1 - index));
            }
            limbs.push(limb);
        }
        let mut value = Self { limbs };
        value.normalise();
        value
    }

    fn to_be_bytes_padded(&self, length: usize) -> Vec<u8> {
        let mut out = vec![0_u8; length];
        let mut position = length;
        for limb in &self.limbs {
            for byte in limb.to_be_bytes().into_iter().rev() {
                if position == 0 {
                    break;
                }
                position -= 1;
                out[position] = byte;
            }
        }
        out
    }

    fn normalise(&mut self) {
        while self.limbs.len() > 1 && self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn bits(&self) -> usize {
        let top = *self
            .limbs
            .last()
            .expect("big unsigned integers are never empty");
        (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
    }

    fn bit(&self, index: usize) -> bool {
        let limb = index / 64;
        if limb >= self.limbs.len() {
            return false;
        }
        (self.limbs[limb] >> (index % 64)) & 1 == 1
    }

    fn cmp(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for index in (0..self.limbs.len()).rev() {
                    match self.limbs[index].cmp(&other.limbs[index]) {
                        Ordering::Equal => {}
                        ordering => return ordering,
                    }
                }
                Ordering::Equal
            }
            ordering => ordering,
        }
    }

    fn shl_assign(&mut self, shift: usize) {
        let limb_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut limbs = vec![0_u64; self.limbs.len() + limb_shift + 1];
        for (index, limb) in self.limbs.iter().enumerate() {
            let value = u128::from(*limb);
            limbs[index + limb_shift] |= (value << bit_shift) as u64;
            if bit_shift > 0 {
                limbs[index + limb_shift + 1] |= (value >> (64 - bit_shift)) as u64;
            }
        }
        self.limbs = limbs;
        self.normalise();
    }

    fn sub_assign(&mut self, other: &Self) {
        debug_assert!(self.cmp(other) != Ordering::Less);
        let mut borrow = 0_u128;
        for index in 0..self.limbs.len() {
            let subtrahend = if index < other.limbs.len() {
                u128::from(other.limbs[index])
            } else {
                0
            } + borrow;
            let minuend = u128::from(self.limbs[index]);
            if minuend >= subtrahend {
                self.limbs[index] = (minuend - subtrahend) as u64;
                borrow = 0;
            } else {
                self.limbs[index] = (minuend + (1_u128 << 64) - subtrahend) as u64;
                borrow = 1;
            }
        }
        self.normalise();
    }

    fn mul(&self, other: &Self) -> Self {
        let mut limbs = vec![0_u64; self.limbs.len() + other.limbs.len()];
        for (i, a) in self.limbs.iter().enumerate() {
            let mut carry = 0_u128;
            for (j, b) in other.limbs.iter().enumerate() {
                let current = u128::from(limbs[i + j]) + u128::from(*a) * u128::from(*b) + carry;
                limbs[i + j] = current as u64;
                carry = current >> 64;
            }
            limbs[i + other.limbs.len()] = carry as u64;
        }
        let mut value = Self { limbs };
        value.normalise();
        value
    }

    fn rem(&self, modulus: &Self) -> Self {
        let mut remainder = Self::zero();
        for index in (0..self.bits()).rev() {
            remainder.shl_assign(1);
            if self.bit(index) {
                remainder.limbs[0] |= 1;
            }
            if remainder.cmp(modulus) != Ordering::Less {
                remainder.sub_assign(modulus);
            }
        }
        remainder
    }

    fn modpow(&self, exponent: u64, modulus: &Self) -> Self {
        let mut result = Self::one();
        let mut base = self.clone();
        let mut exponent = exponent;
        while exponent > 0 {
            if exponent & 1 == 1 {
                result = result.mul(&base).rem(modulus);
            }
            base = base.mul(&base).rem(modulus);
            exponent >>= 1;
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Base64
// ---------------------------------------------------------------------------

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, OracleError> {
    let mut output = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0_u32;
    let mut bits = 0_u32;
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            break;
        }
        let value = u32::from(
            base64_value(byte).ok_or_else(|| invalid_key("public key is not valid base64"))?,
        );
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// DER parsing
// ---------------------------------------------------------------------------

struct DerReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    /// Read one tag, length, value triple.
    ///
    /// Every offset is formed with checked arithmetic (`ZEPH-RS-17` /
    /// `ZR-26`): a long form length such as `0x88 ff ff ff ff ff ff ff ff`
    /// decodes to `usize::MAX`, and `cursor + length` would overflow (a panic
    /// in debug builds, a wrapped bounds check in release builds) before the
    /// truncation check could reject it.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), OracleError> {
        let header_end = self
            .position
            .checked_add(2)
            .ok_or_else(|| invalid_key("truncated DER element header"))?;
        if header_end > self.data.len() {
            return Err(invalid_key("truncated DER element header"));
        }
        let tag = self.data[self.position];
        let length_byte = self.data[self.position + 1];
        let mut cursor = header_end;
        let length = if length_byte & 0x80 == 0 {
            usize::from(length_byte)
        } else {
            let count = usize::from(length_byte & 0x7f);
            let lengths_end = cursor
                .checked_add(count)
                .ok_or_else(|| invalid_key("invalid DER length"))?;
            if count == 0 || count > core::mem::size_of::<usize>() || lengths_end > self.data.len()
            {
                return Err(invalid_key("invalid DER length"));
            }
            let mut length = 0_usize;
            for byte in &self.data[cursor..lengths_end] {
                length = (length << 8) | usize::from(*byte);
            }
            cursor = lengths_end;
            length
        };
        let end = cursor
            .checked_add(length)
            .ok_or_else(|| invalid_key("DER element length overflows"))?;
        if end > self.data.len() {
            return Err(invalid_key("truncated DER element body"));
        }
        let content = &self.data[cursor..end];
        self.position = end;
        Ok((tag, content))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<&'a [u8], OracleError> {
        let (tag, content) = self.read_tlv()?;
        if tag != expected {
            return Err(invalid_key(format!(
                "unexpected DER tag 0x{tag:02x}, expected 0x{expected:02x}"
            )));
        }
        Ok(content)
    }
}

fn parse_unsigned_integer(content: &[u8]) -> Result<Vec<u8>, OracleError> {
    if content.is_empty() {
        return Err(invalid_key("empty DER INTEGER"));
    }
    if content[0] & 0x80 != 0 {
        return Err(invalid_key("negative DER INTEGER"));
    }
    let start = if content.len() > 1 && content[0] == 0 && content[1] & 0x80 != 0 {
        1
    } else {
        0
    };
    Ok(content[start..].to_vec())
}

fn parse_u64_be(bytes: &[u8]) -> Result<u64, OracleError> {
    if bytes.len() > 8 {
        return Err(invalid_key("RSA public exponent does not fit in u64"));
    }
    let mut value = 0_u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

fn parse_rsa_public_key_content(seq: &[u8]) -> Result<(BigUint, u64), OracleError> {
    let mut reader = DerReader::new(seq);
    let modulus_bytes = parse_unsigned_integer(reader.expect_tag(0x02)?)?;
    let exponent_bytes = parse_unsigned_integer(reader.expect_tag(0x02)?)?;
    let modulus = BigUint::from_be_bytes(&modulus_bytes);
    let exponent = parse_u64_be(&exponent_bytes)?;
    Ok((modulus, exponent))
}

fn parse_rsa_public_key(der: &[u8]) -> Result<(BigUint, u64), OracleError> {
    let mut reader = DerReader::new(der);
    let seq = reader.expect_tag(0x30)?;
    parse_rsa_public_key_content(seq)
}

fn parse_der_key(der: &[u8]) -> Result<(BigUint, u64), OracleError> {
    let mut reader = DerReader::new(der);
    let outer = reader.expect_tag(0x30)?;
    let first = *outer
        .first()
        .ok_or_else(|| invalid_key("empty DER SEQUENCE"))?;
    if first == 0x30 {
        // SubjectPublicKeyInfo: AlgorithmIdentifier SEQUENCE then BIT STRING.
        let mut inner = DerReader::new(outer);
        let _algorithm = inner.expect_tag(0x30)?;
        let bit_string = inner.expect_tag(0x03)?;
        if bit_string.is_empty() || bit_string[0] != 0 {
            return Err(invalid_key("unsupported BIT STRING contents"));
        }
        parse_rsa_public_key(&bit_string[1..])
    } else if first == 0x02 {
        // PKCS#1 RSAPublicKey SEQUENCE.
        parse_rsa_public_key_content(outer)
    } else {
        Err(invalid_key("unsupported public key structure"))
    }
}

fn decode_pem(pem: &str) -> Result<Vec<u8>, OracleError> {
    let mut in_body = false;
    let mut base64 = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_body = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_body {
            base64.push_str(line);
        }
    }
    if !in_body || base64.is_empty() {
        return Err(invalid_key("public key is not PEM encoded"));
    }
    base64_decode(&base64)
}

// ---------------------------------------------------------------------------
// RSA public key
// ---------------------------------------------------------------------------

/// A parsed RSA public key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RsaPublicKey {
    modulus: BigUint,
    exponent: u64,
}

impl RsaPublicKey {
    fn from_der(der: &[u8]) -> Result<Self, OracleError> {
        let (modulus, exponent) = parse_der_key(der)?;
        if exponent < 3 || exponent & 1 == 0 {
            return Err(invalid_key("invalid RSA public exponent"));
        }
        if modulus.bits() < 512 {
            return Err(invalid_key("RSA modulus is smaller than 512 bits"));
        }
        Ok(Self { modulus, exponent })
    }

    fn from_pem(pem: &str) -> Result<Self, OracleError> {
        let der = decode_pem(pem)?;
        Self::from_der(&der)
    }

    /// Verify `signature` over `message`.
    ///
    /// Mirrors OpenSSL `rsa_ossl_public_decrypt` (`ZEPH-RS-01` / `ZR-04`):
    /// the signature must be exactly the modulus length (`RSA_R_WRONG_
    /// SIGNATURE_LENGTH`) and, read as a big endian integer, strictly less
    /// than the modulus (`RSA_R_DATA_TOO_LARGE_FOR_MODULUS`). Without the
    /// range check `s + n` would verify whenever it still fits in 64 bytes,
    /// so a miner could rewrite an honest oracle signature into a record the
    /// C++ node rejects.
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), OracleError> {
        let length = self.modulus.bits().div_ceil(8);
        if signature.len() != length {
            return Err(OracleError::InvalidSignature);
        }
        let value = BigUint::from_be_bytes(signature);
        if value.cmp(&self.modulus) != Ordering::Less {
            return Err(OracleError::InvalidSignature);
        }
        let expected = expected_emsa(message, length).ok_or(OracleError::InvalidSignature)?;
        let encoded = value
            .modpow(self.exponent, &self.modulus)
            .to_be_bytes_padded(length);
        if encoded == expected {
            Ok(())
        } else {
            Err(OracleError::InvalidSignature)
        }
    }
}

/// Build the strict RFC 8017 EMSA-PKCS1-v1.5 SHA-256 encoding for `message`.
///
/// Returns `None` when `length` is too small to hold a valid encoding.
fn expected_emsa(message: &[u8], length: usize) -> Option<Vec<u8>> {
    let digest = Sha256::digest(message);
    let trailer_len = DIGEST_INFO_PREFIX.len() + digest.len();
    if length < 3 + MIN_PS_LEN + trailer_len {
        return None;
    }
    let padding_len = length - 3 - trailer_len;
    let mut encoding = Vec::with_capacity(length);
    encoding.push(0x00);
    encoding.push(0x01);
    encoding.extend(std::iter::repeat_n(0xff, padding_len));
    encoding.push(0x00);
    encoding.extend_from_slice(&DIGEST_INFO_PREFIX);
    encoding.extend_from_slice(&digest);
    Some(encoding)
}

/// Verify an RSA-512 PKCS#1 v1.5 SHA-256 signature against a PEM public key.
///
/// `message` is the canonical signed payload and `signature` is the 64 byte
/// big endian RSA signature stored in the pricing record.
pub(crate) fn verify_signature(
    public_key_pem: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), OracleError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(OracleError::InvalidSignature);
    }
    let key = RsaPublicKey::from_pem(public_key_pem)?;
    key.verify(message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAO5hVuc6ylYMbj3WhqOMoAcJ0SD4e3zW\n\
edsUmhQeYwBkelAaFyxhX4ZotP+b/cFr2mX5iuND1znEnMZkyg+YmtkCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

    const TESTNET_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMdjZLVtXH/nK3L+fXyaquZFrkHpKimc\n\
681dPqESb8CCZrckTyd3O0xGegU8dVIFUWM8mzylv09zlgrzigkfedECAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

    const DEVNET_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMeemxHwMpvZktW4KHkFrWwjqCsVlQYF\n\
T2zWK4n7mICZY3MhS+mFPVXWq1NdpTVZBpcisaBL557eBWBzNMkDT5kCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

    fn biguint_from_hex(hex: &str) -> BigUint {
        BigUint::from_be_bytes(&hex_bytes(hex))
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn biguint_multiplication_and_modpow_match_known_values() {
        assert_eq!(
            biguint_from_hex("7b").mul(&biguint_from_hex("0d")),
            biguint_from_hex("063f")
        );
        assert_eq!(
            biguint_from_hex("02").modpow(10, &biguint_from_hex("07")),
            biguint_from_hex("02")
        );
        assert_eq!(
            biguint_from_hex("03").modpow(4, &biguint_from_hex("05")),
            biguint_from_hex("01")
        );
    }

    #[test]
    fn mainnet_and_devnet_keys_parse() {
        for key in [MAINNET_KEY, TESTNET_KEY, DEVNET_KEY] {
            let parsed = RsaPublicKey::from_pem(key).unwrap();
            assert_eq!(parsed.exponent, 65_537);
            assert_eq!(parsed.modulus.bits(), 512);
        }
    }

    #[test]
    fn testnet_modulus_parses() {
        let key = RsaPublicKey::from_pem(TESTNET_KEY).unwrap();
        assert_eq!(key.exponent, 65_537);
        assert_eq!(key.modulus.bits(), 512);
        assert_eq!(
            key.modulus.to_be_bytes_padded(64),
            hex_bytes(
                "c76364b56d5c7fe72b72fe7d7c9aaae645ae41e92a299cebcd5d3ea1126fc08\
                 266b7244f27773b4c467a053c75520551633c9b3ca5bf4f73960af38a091f79d1"
            )
        );
    }

    #[test]
    fn reference_testnet_signature_verifies() {
        let message =
            b"{\"spot\":2915484310000,\"moving_average\":2924650120000,\"timestamp\":1691040826}";
        let signature = hex_bytes(
            "a4eebd24d684240635f8f0dae4347a87f951ff8220495f6982e4e52359bc1fb8\
             028b11e02e4ddea503b3c175984836e90e4f65599ab2b1fa632ccb4a915a95f9",
        );
        verify_signature(TESTNET_KEY, message, &signature).unwrap();
    }

    #[test]
    fn strict_emsa_encoding_is_exact() {
        let message = b"{\"spot\":1,\"timestamp\":2}";
        let encoding = expected_emsa(message, 64).unwrap();
        assert_eq!(encoding[0], 0x00);
        assert_eq!(encoding[1], 0x01);
        // Padding string length is 64 - 3 - (19 + 32) = 10 bytes of 0xff.
        assert_eq!(&encoding[2..12], &[0xff; 10]);
        assert_eq!(encoding[12], 0x00);
        assert_eq!(&encoding[13..32], &DIGEST_INFO_PREFIX);
        assert_eq!(&encoding[32..64], &Sha256::digest(message)[..]);

        // The strict encoding always begins 0x00 0x01. A recovered encoding
        // that begins 0x00 0x00 (the Bleichenbacher forgery shape) can never
        // equal it, leaving zero slack.
        let mut slack = encoding.clone();
        slack[1] = 0x00;
        assert_ne!(slack, expected_emsa(message, 64).unwrap());

        // A different message changes the trailing digest, not the prefix.
        let other = expected_emsa(b"{\"spot\":1,\"timestamp\":3}", 64).unwrap();
        assert_eq!(other[..32], encoding[..32]);
        assert_ne!(other[32..], encoding[32..]);
    }

    #[test]
    fn modulus_too_small_is_rejected() {
        // A 62 byte modulus is 496 bits, below the RSA-512 minimum.
        let mut modulus = vec![0xff; 62];
        modulus.insert(0, 0x00);
        let mut rsa = Vec::new();
        rsa.push(0x02);
        rsa.push(modulus.len() as u8);
        rsa.extend_from_slice(&modulus);
        rsa.push(0x02);
        rsa.push(0x03);
        rsa.extend_from_slice(&[0x01, 0x00, 0x01]);
        let mut outer = Vec::new();
        outer.push(0x30);
        outer.push(rsa.len() as u8);
        outer.extend_from_slice(&rsa);
        assert!(RsaPublicKey::from_der(&outer).is_err());
    }

    /// Big endian addition of two equal length byte strings, returning `None`
    /// when the sum needs an extra byte.
    fn add_be(left: &[u8], right: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![0_u8; left.len()];
        let mut carry = 0_u16;
        for index in (0..left.len()).rev() {
            let sum = u16::from(left[index]) + u16::from(right[index]) + carry;
            out[index] = sum as u8;
            carry = sum >> 8;
        }
        (carry == 0).then_some(out)
    }

    /// `ZEPH-RS-01` / `ZR-04`: a captured devnet oracle signature `s` whose
    /// `s + n` still fits in 64 bytes. `s` verifies; `s + n` maps to the
    /// same `s^e mod n` but OpenSSL rejects it as too large for the modulus,
    /// so it must be rejected here too.
    #[test]
    fn zeph_rs_01_signature_at_or_above_the_modulus_is_rejected() {
        // devnet_blocks.json height 632324 (HF11, spot and timestamp only).
        let message = b"{\"spot\":73755680000,\"timestamp\":1796514288}";
        let signature = hex_bytes(
            "2b5d832a7b65593ebf9257c3b0c3005c841b01e4a6607a2578dd9cea35e8c10e\
             7f1fe3da59f9efaff9f20364ef9d4300150b44ad559a5b21d624bbe7b83e2565",
        );
        verify_signature(DEVNET_KEY, message, &signature).unwrap();

        let key = RsaPublicKey::from_pem(DEVNET_KEY).unwrap();
        let modulus = key.modulus.to_be_bytes_padded(64);
        let forged = add_be(&signature, &modulus).expect("s + n fits in 64 bytes");
        // The forgery is the same residue: without the range check it would
        // pass the EMSA comparison.
        assert_eq!(
            BigUint::from_be_bytes(&forged).rem(&key.modulus),
            BigUint::from_be_bytes(&signature)
        );
        assert_eq!(
            verify_signature(DEVNET_KEY, message, &forged),
            Err(OracleError::InvalidSignature)
        );
        // `n` itself and an all 0xff signature are out of range as well.
        assert_eq!(
            key.verify(message, &modulus),
            Err(OracleError::InvalidSignature)
        );
        assert_eq!(
            key.verify(message, &[0xff; 64]),
            Err(OracleError::InvalidSignature)
        );
        // Wrong lengths are rejected before any arithmetic, also on the
        // internal entry point.
        assert_eq!(
            key.verify(message, &signature[1..]),
            Err(OracleError::InvalidSignature)
        );
        let mut long = vec![0_u8];
        long.extend_from_slice(&signature);
        assert_eq!(
            key.verify(message, &long),
            Err(OracleError::InvalidSignature)
        );
    }

    /// `ZEPH-RS-17` / `ZR-26`: DER lengths that would overflow `usize`
    /// arithmetic are rejected with an error instead of panicking.
    #[test]
    fn zeph_rs_17_der_length_overflow_is_an_error() {
        // SEQUENCE with an eight byte long form length of usize::MAX.
        let overflow = [0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(RsaPublicKey::from_der(&overflow).is_err());
        // A length of usize::MAX - 1 also overflows `cursor + length`.
        let near = [0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe];
        assert!(RsaPublicKey::from_der(&near).is_err());
        // More length bytes than a usize holds.
        let wide = [0x30, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(RsaPublicKey::from_der(&wide).is_err());
        // Truncated headers and bodies.
        assert!(RsaPublicKey::from_der(&[0x30]).is_err());
        assert!(RsaPublicKey::from_der(&[0x30, 0x82, 0x01]).is_err());
        assert!(RsaPublicKey::from_der(&[0x30, 0x05, 0x02]).is_err());
        // An overflowing length nested inside a valid outer SEQUENCE.
        let nested = [
            0x30, 0x0a, 0x02, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(RsaPublicKey::from_der(&nested).is_err());
    }

    #[test]
    fn malformed_pem_is_rejected() {
        assert!(RsaPublicKey::from_pem("").is_err());
        assert!(RsaPublicKey::from_pem("not a pem").is_err());
        assert!(RsaPublicKey::from_pem(
            "-----BEGIN PUBLIC KEY-----\nnot base64!!!\n-----END PUBLIC KEY-----\n"
        )
        .is_err());
    }
}
