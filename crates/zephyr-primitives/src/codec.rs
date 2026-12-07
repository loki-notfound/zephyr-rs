//! Little-endian binary reader and writer used by CryptoNote wire formats.

use alloc::vec::Vec;
use core::fmt;

/// Errors produced while decoding or encoding binary data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The input ended before a complete value could be read.
    UnexpectedEof,
    /// A varint did not terminate.
    VarintOverflow,
    /// A varint used more bytes than its canonical encoding.
    NonCanonicalVarint,
    /// A length did not fit the destination type.
    LengthOverflow,
    /// A variant tag was not one of the known discriminator bytes.
    UnknownVariantTag(u8),
    /// The reader was not fully consumed.
    TrailingBytes,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedEof => "unexpected end of input",
            Self::VarintOverflow => "varint overflow",
            Self::NonCanonicalVarint => "non-canonical varint",
            Self::LengthOverflow => "length overflow",
            Self::UnknownVariantTag(tag) => {
                return write!(f, "unknown variant tag 0x{tag:02x}");
            }
            Self::TrailingBytes => "trailing bytes after value",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CodecError {}

/// A cursor over a byte slice.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// Wrap an input slice.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    /// Number of bytes consumed so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Number of bytes still available.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.input.len() - self.position
    }

    /// Borrow the unconsumed input.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        &self.input[self.position..]
    }

    /// Read one byte.
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        let byte = *self
            .input
            .get(self.position)
            .ok_or(CodecError::UnexpectedEof)?;
        self.position += 1;
        Ok(byte)
    }

    /// Read a little-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        let bytes = self.read_array::<2>()?;
        Ok(u16::from_le_bytes(bytes))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        let bytes = self.read_array::<4>()?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        let bytes = self.read_array::<8>()?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Read a CryptoNote varint.
    pub fn read_varint(&mut self) -> Result<u64, CodecError> {
        let (value, consumed) = crate::varint::decode(&self.input[self.position..])?;
        self.position += consumed;
        Ok(value)
    }

    /// Read exactly `N` bytes.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let end = self
            .position
            .checked_add(N)
            .ok_or(CodecError::LengthOverflow)?;
        let slice = self
            .input
            .get(self.position..end)
            .ok_or(CodecError::UnexpectedEof)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        self.position = end;
        Ok(out)
    }

    /// Read exactly `len` bytes.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(CodecError::LengthOverflow)?;
        let slice = self
            .input
            .get(self.position..end)
            .ok_or(CodecError::UnexpectedEof)?;
        self.position = end;
        Ok(slice)
    }

    /// Read a length-prefixed byte string.
    pub fn read_var_bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.read_varint()?;
        let len = usize::try_from(len).map_err(|_| CodecError::LengthOverflow)?;
        self.read_bytes(len)
    }

    /// Fail if any input remains.
    pub fn finish(&self) -> Result<(), CodecError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

/// A growable little-endian byte writer.
#[derive(Debug, Clone, Default)]
pub struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    /// Create an empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Create a writer with preallocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
        }
    }

    /// Append one byte.
    pub fn write_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    /// Append a little-endian `u16`.
    pub fn write_u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    /// Append a little-endian `u32`.
    pub fn write_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    /// Append a little-endian `u64`.
    pub fn write_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    /// Append a CryptoNote varint.
    pub fn write_varint(&mut self, value: u64) {
        crate::varint::encode(value, &mut self.bytes);
    }

    /// Append raw bytes.
    pub fn write_bytes(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    /// Append a length-prefixed byte string.
    pub fn write_var_bytes(&mut self, value: &[u8]) {
        self.write_varint(value.len() as u64);
        self.write_bytes(value);
    }

    /// Borrow the written bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the writer and return its bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
