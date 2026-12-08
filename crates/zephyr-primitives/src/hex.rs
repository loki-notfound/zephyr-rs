//! Strict hexadecimal decoding shared by every crate that accepts hex from an
//! untrusted peer, daemon, or RPC client.
//!
//! `u8::from_str_radix` accepts a leading `+` (`"+f"` parses as `15`), so it
//! is not a hex validator. The C++ fix for `ZEPH-SB-001` decodes oracle
//! signatures with `epee::string_tools::hex_to_pod`, which rejects every
//! character outside `[0-9a-fA-F]`; these helpers enforce the same rule.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

/// The value of one hex digit, or `None` for any other byte.
#[must_use]
pub const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode an even length string of hex digits. Any other character, a sign,
/// whitespace, or an odd length is rejected.
#[must_use]
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|pair| Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

/// Decode exactly `N` bytes (`2 * N` hex digits).
#[must_use]
pub fn decode_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    decode_hex(text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_both_cases() {
        assert_eq!(decode_hex("00ffA0b1"), Some(vec![0x00, 0xff, 0xa0, 0xb1]));
        assert_eq!(decode_hex(""), Some(Vec::new()));
        assert_eq!(decode_hex_array::<2>("beef"), Some([0xbe, 0xef]));
    }

    /// `ZEPH-SB-001`: non-hex characters, including the `+` sign that
    /// `from_str_radix` tolerates, are rejected.
    #[test]
    fn rejects_signs_whitespace_and_odd_lengths() {
        for text in ["+f", "-1", " f", "f ", "0x", "g0", "abc", "\u{e9}a"] {
            assert_eq!(decode_hex(text), None, "{text:?}");
        }
        assert_eq!(decode_hex_array::<2>("bee"), None);
        assert_eq!(decode_hex_array::<2>("beefee"), None);
    }
}
