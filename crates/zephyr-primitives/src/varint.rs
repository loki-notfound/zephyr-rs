//! CryptoNote unsigned LEB128 varints.

use crate::codec::CodecError;

/// Number of bytes required to encode `value` as a varint.
#[must_use]
pub const fn encoded_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Append `value` to `out` as a CryptoNote varint.
pub fn encode(value: u64, out: &mut alloc::vec::Vec<u8>) {
    let mut value = value;
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).unwrap_or(0) | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0));
}

/// Decode a varint from the start of `input`.
///
/// Returns the value and the number of consumed bytes.
pub fn decode(input: &[u8]) -> Result<(u64, usize), CodecError> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for (index, byte) in input.iter().enumerate() {
        let byte = *byte;
        if shift >= 64 {
            return Err(CodecError::VarintOverflow);
        }
        let chunk = u64::from(byte & 0x7f);
        if shift == 63 && chunk > 1 {
            return Err(CodecError::VarintOverflow);
        }
        value |= chunk.checked_shl(shift).ok_or(CodecError::VarintOverflow)?;
        if byte & 0x80 == 0 {
            // Reject non-canonical encodings, matching the reference reader.
            if encoded_len(value) != index + 1 {
                return Err(CodecError::NonCanonicalVarint);
            }
            return Ok((value, index + 1));
        }
        shift += 7;
    }
    Err(CodecError::UnexpectedEof)
}
