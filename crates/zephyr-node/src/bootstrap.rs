//! The `blockchain.raw` bootstrap file of `zephyr-blockchain-export`.
//!
//! The layout follows `src/blockchain_utilities/bootstrap_file.cpp` and
//! `bootstrap_serialization.h` of the C++ reference byte for byte:
//!
//! ```text
//! u32 LE   file magic 0x28721586
//! header   header_size bytes (1024 from the exporter), zero padded:
//!            u32 LE  length of the serialized bootstrap::file_info
//!            file_info   { u8 major_version, u8 minor_version,
//!                          varint header_size }
//!            u32 LE  length of the serialized bootstrap::blocks_info
//!            blocks_info { varint block_first, varint block_last,
//!                          varint block_last_pos }
//! chunks   repeated until the end of the file:
//!            u32 LE  chunk_size (1 ..= BUFFER_SIZE)
//!            chunk_size bytes holding NUM_BLOCKS_PER_CHUNK (1)
//!            bootstrap::block_package
//! ```
//!
//! A `block_package` is the binary archive of `{ block, vector<transaction>,
//! varint block_weight, difficulty_type cumulative_difficulty, varint
//! coins_generated }`. `difficulty_type` is two varints, the high then the
//! low 64 bits. Files of major version 0 carry `block_package_1`, whose
//! cumulative difficulty is a single varint.
//!
//! [`BootstrapReader`] streams the file one chunk at a time and never holds
//! more than one `BUFFER_SIZE` chunk in memory. Every size and count is
//! bounded before anything is allocated, so a malformed file cannot amplify
//! memory use.
#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};

use thiserror::Error;
use zephyr_primitives::rct::{RctSig, RctType};
use zephyr_primitives::{Block, CodecError, Reader, Transaction, TransactionPrefix, TxIn, Writer};

/// `blockchain_raw_magic`: the leading 4 bytes of `sha1("Monero bootstrap
/// file")`, stored little endian.
pub const BLOCKCHAIN_RAW_MAGIC: u32 = 0x2872_1586;
/// The `header_size` written by the C++ exporter.
pub const HEADER_SIZE: u32 = 1024;
/// `BUFFER_SIZE`: the largest chunk the C++ importer accepts.
pub const BUFFER_SIZE: u32 = 2 * 1024 * 1024;
/// `NUM_BLOCKS_PER_CHUNK`: every chunk holds exactly one block package.
pub const NUM_BLOCKS_PER_CHUNK: u64 = 1;
/// The `buf1[2048]` bound the C++ reader puts on each header structure.
pub const MAX_HEADER_STRUCT_SIZE: u32 = 2048;
/// The largest `header_size` this reader accepts. The exporter always
/// writes [`HEADER_SIZE`]; the cap only keeps a forged header from forcing a
/// large allocation.
pub const MAX_HEADER_SIZE: u32 = 64 * 1024;
/// The bootstrap file major version written by the current exporter.
pub const CURRENT_MAJOR_VERSION: u8 = 1;

/// Errors raised while reading or writing a bootstrap file.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// The underlying reader or writer failed.
    #[error("bootstrap io error: {0}")]
    Io(#[from] std::io::Error),
    /// The file does not start with [`BLOCKCHAIN_RAW_MAGIC`].
    #[error("bootstrap file not recognized: magic 0x{0:08x}")]
    BadMagic(u32),
    /// The file uses a major version this reader does not know.
    #[error("unsupported bootstrap file major version {0}")]
    UnsupportedVersion(u8),
    /// The header is malformed or exceeds its bounds.
    #[error("invalid bootstrap header: {0}")]
    InvalidHeader(String),
    /// A chunk size is zero.
    #[error("empty chunk at file offset {offset}")]
    EmptyChunk {
        /// File offset of the chunk size field.
        offset: u64,
    },
    /// A chunk size exceeds [`BUFFER_SIZE`].
    #[error("chunk of {size} bytes at file offset {offset} exceeds the {BUFFER_SIZE} byte limit")]
    ChunkTooLarge {
        /// Declared chunk size.
        size: u32,
        /// File offset of the chunk size field.
        offset: u64,
    },
    /// The file ends inside a chunk or a chunk size field.
    #[error("bootstrap file truncated at offset {offset}: {missing} more bytes expected")]
    Truncated {
        /// File offset where the data ran out.
        offset: u64,
        /// Bytes still missing.
        missing: u64,
    },
    /// A chunk does not decode to exactly one block package.
    #[error("malformed block package at height {height}: {reason}")]
    MalformedPackage {
        /// Height of the block package.
        height: u64,
        /// Decoder message.
        reason: String,
    },
}

/// `bootstrap::file_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    /// File format major version.
    pub major_version: u8,
    /// File format minor version.
    pub minor_version: u8,
    /// Size of the header area that follows the magic.
    pub header_size: u32,
}

/// `bootstrap::blocks_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlocksInfo {
    /// Zero based height of the first block in the file.
    pub block_first: u64,
    /// Zero based height of the last block, as requested at export time.
    pub block_last: u64,
    /// File position of the last block (the exporter writes zero).
    pub block_last_pos: u64,
}

/// The decoded file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapHeader {
    /// `bootstrap::file_info`.
    pub file_info: FileInfo,
    /// `bootstrap::blocks_info`.
    pub blocks_info: BlocksInfo,
}

impl BootstrapHeader {
    /// The header the current C++ exporter writes for `block_first ..=
    /// block_last`.
    #[must_use]
    pub fn new(block_first: u64, block_last: u64) -> Self {
        Self {
            file_info: FileInfo {
                major_version: CURRENT_MAJOR_VERSION,
                minor_version: 0,
                header_size: HEADER_SIZE,
            },
            blocks_info: BlocksInfo {
                block_first,
                block_last,
                block_last_pos: 0,
            },
        }
    }

    /// Serialize the magic and the zero padded header area, exactly as
    /// `BootstrapFile::initialize_file` does.
    pub fn to_bytes(&self) -> Result<Vec<u8>, BootstrapError> {
        let mut info = Writer::new();
        info.write_u8(self.file_info.major_version);
        info.write_u8(self.file_info.minor_version);
        info.write_varint(u64::from(self.file_info.header_size));
        let info = info.into_bytes();

        let mut blocks = Writer::new();
        blocks.write_varint(self.blocks_info.block_first);
        blocks.write_varint(self.blocks_info.block_last);
        blocks.write_varint(self.blocks_info.block_last_pos);
        let blocks = blocks.into_bytes();

        let mut header = Writer::new();
        header.write_u32(info.len() as u32);
        header.write_bytes(&info);
        header.write_u32(blocks.len() as u32);
        header.write_bytes(&blocks);
        let mut header = header.into_bytes();
        let size = self.file_info.header_size as usize;
        if header.len() > size {
            return Err(BootstrapError::InvalidHeader(format!(
                "header structures need {} bytes, more than header_size {size}",
                header.len()
            )));
        }
        header.resize(size, 0);

        let mut out = Vec::with_capacity(4 + size);
        out.extend_from_slice(&BLOCKCHAIN_RAW_MAGIC.to_le_bytes());
        out.extend_from_slice(&header);
        Ok(out)
    }

    /// Read the magic and the header area, leaving `input` at the first
    /// chunk (`seek_to_first_chunk`).
    pub fn read(input: &mut impl Read) -> Result<Self, BootstrapError> {
        let mut magic = [0_u8; 4];
        read_exact_at(input, &mut magic, 0)?;
        let magic = u32::from_le_bytes(magic);
        if magic != BLOCKCHAIN_RAW_MAGIC {
            return Err(BootstrapError::BadMagic(magic));
        }

        // The first structure lives at the start of the header area; read
        // its length and body before we know `header_size`.
        let mut length = [0_u8; 4];
        read_exact_at(input, &mut length, 4)?;
        let info_len = bounded_struct_len(u32::from_le_bytes(length), "file_info")?;
        let mut info_bytes = vec![0_u8; info_len];
        read_exact_at(input, &mut info_bytes, 8)?;
        let mut r = Reader::new(&info_bytes);
        let file_info = FileInfo {
            major_version: r.read_u8().map_err(header_codec)?,
            minor_version: r.read_u8().map_err(header_codec)?,
            header_size: u32::try_from(r.read_varint().map_err(header_codec)?)
                .map_err(|_| BootstrapError::InvalidHeader("header_size overflow".to_owned()))?,
        };
        r.finish().map_err(header_codec)?;
        if file_info.major_version > CURRENT_MAJOR_VERSION {
            return Err(BootstrapError::UnsupportedVersion(file_info.major_version));
        }
        if file_info.header_size > MAX_HEADER_SIZE {
            return Err(BootstrapError::InvalidHeader(format!(
                "header_size {} exceeds {MAX_HEADER_SIZE}",
                file_info.header_size
            )));
        }

        let mut consumed = 4 + info_len;
        read_exact_at(input, &mut length, (4 + consumed) as u64)?;
        let blocks_len = bounded_struct_len(u32::from_le_bytes(length), "blocks_info")?;
        consumed += 4;
        let mut blocks_bytes = vec![0_u8; blocks_len];
        read_exact_at(input, &mut blocks_bytes, (4 + consumed) as u64)?;
        consumed += blocks_len;
        let mut r = Reader::new(&blocks_bytes);
        let blocks_info = BlocksInfo {
            block_first: r.read_varint().map_err(header_codec)?,
            block_last: r.read_varint().map_err(header_codec)?,
            block_last_pos: r.read_varint().map_err(header_codec)?,
        };
        r.finish().map_err(header_codec)?;

        // `import_file.seekg(sizeof(file_magic) + bfi.header_size)`.
        let header_size = file_info.header_size as usize;
        if consumed > header_size {
            return Err(BootstrapError::InvalidHeader(format!(
                "header structures need {consumed} bytes, more than header_size {header_size}"
            )));
        }
        let mut padding = vec![0_u8; header_size - consumed];
        read_exact_at(input, &mut padding, (4 + consumed) as u64)?;

        Ok(Self {
            file_info,
            blocks_info,
        })
    }

    /// File offset of the first chunk.
    #[must_use]
    pub fn first_chunk_offset(&self) -> u64 {
        4 + u64::from(self.file_info.header_size)
    }
}

fn bounded_struct_len(length: u32, name: &str) -> Result<usize, BootstrapError> {
    if length == 0 || length > MAX_HEADER_STRUCT_SIZE {
        return Err(BootstrapError::InvalidHeader(format!(
            "bootstrap::{name} size {length} is outside 1..={MAX_HEADER_STRUCT_SIZE}"
        )));
    }
    Ok(length as usize)
}

fn header_codec(error: CodecError) -> BootstrapError {
    BootstrapError::InvalidHeader(error.to_string())
}

/// `read_exact` that reports a short read as [`BootstrapError::Truncated`].
fn read_exact_at(
    input: &mut impl Read,
    buffer: &mut [u8],
    offset: u64,
) -> Result<(), BootstrapError> {
    let filled = read_up_to(input, buffer)?;
    if filled < buffer.len() {
        return Err(BootstrapError::Truncated {
            offset: offset + filled as u64,
            missing: (buffer.len() - filled) as u64,
        });
    }
    Ok(())
}

/// Fill as much of `buffer` as the input provides; returns the byte count.
fn read_up_to(input: &mut impl Read, buffer: &mut [u8]) -> Result<usize, BootstrapError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(filled)
}

/// `bootstrap::block_package`: one block with its full transactions and the
/// metadata the C++ fast import path stores without recomputing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPackage {
    /// The decoded block.
    pub block: Block,
    /// The exact block bytes from the file.
    pub block_blob: Vec<u8>,
    /// The exact non-coinbase transaction bytes, in block order.
    pub tx_blobs: Vec<Vec<u8>>,
    /// `get_block_weight` of the source chain.
    pub block_weight: u64,
    /// `get_block_cumulative_difficulty` of the source chain.
    pub cumulative_difficulty: u128,
    /// `get_block_already_generated_coins` of the source chain.
    pub coins_generated: u64,
}

impl BlockPackage {
    /// Decode one chunk. `major_version` selects `block_package_1` (0) or
    /// `block_package` (1). The chunk must be consumed exactly, and the
    /// transaction list must match the block's `tx_hashes`.
    pub fn decode(chunk: &[u8], major_version: u8, height: u64) -> Result<Self, BootstrapError> {
        let malformed = |reason: String| BootstrapError::MalformedPackage { height, reason };
        let codec = |error: CodecError| malformed(error.to_string());
        let mut r = Reader::new(chunk);
        let block = Block::read(&mut r).map_err(codec)?;
        let block_blob = chunk[..r.position()].to_vec();
        // Re-decode the exact bytes so the stored blob is canonical.
        Block::from_bytes(&block_blob).map_err(codec)?;

        let count = r.read_varint().map_err(codec)?;
        // Each transaction takes well over one byte, and the list must name
        // exactly the block's transactions; both bound the count before any
        // allocation.
        if count != block.tx_hashes.len() as u64 || count > r.remaining() as u64 {
            return Err(malformed(format!(
                "transaction count {count} does not match the {} block transaction ids",
                block.tx_hashes.len()
            )));
        }
        let mut tx_blobs = Vec::with_capacity(block.tx_hashes.len());
        for hash in &block.tx_hashes {
            let start = r.position();
            skip_transaction(&mut r).map_err(codec)?;
            let blob = &chunk[start..r.position()];
            let tx = Transaction::from_bytes(blob).map_err(codec)?;
            if tx.hash() != *hash {
                return Err(malformed(
                    "transaction does not hash to its block transaction id".to_owned(),
                ));
            }
            tx_blobs.push(blob.to_vec());
        }

        let block_weight = r.read_varint().map_err(codec)?;
        let cumulative_difficulty = if major_version == 0 {
            u128::from(r.read_varint().map_err(codec)?)
        } else {
            let high = r.read_varint().map_err(codec)?;
            let low = r.read_varint().map_err(codec)?;
            (u128::from(high) << 64) | u128::from(low)
        };
        let coins_generated = r.read_varint().map_err(codec)?;
        r.finish().map_err(codec)?;

        Ok(Self {
            block,
            block_blob,
            tx_blobs,
            block_weight,
            cumulative_difficulty,
            coins_generated,
        })
    }

    /// Decode only the leading block of a chunk, for the cheap id check of
    /// blocks that are already stored.
    pub fn decode_block(chunk: &[u8], height: u64) -> Result<Block, BootstrapError> {
        let mut r = Reader::new(chunk);
        Block::read(&mut r).map_err(|error| BootstrapError::MalformedPackage {
            height,
            reason: error.to_string(),
        })
    }

    /// Encode this package as `major_version` 1 (`block_package`), the
    /// layout `BootstrapFile::write_block` produces.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(&self.block_blob);
        w.write_varint(self.tx_blobs.len() as u64);
        for blob in &self.tx_blobs {
            w.write_bytes(blob);
        }
        w.write_varint(self.block_weight);
        w.write_varint((self.cumulative_difficulty >> 64) as u64);
        w.write_varint(self.cumulative_difficulty as u64);
        w.write_varint(self.coins_generated);
        w.into_bytes()
    }
}

/// Advance `r` over one serialized transaction.
///
/// `Transaction::read` treats the rest of its input as the prunable RingCT
/// section, which is right for a standalone blob but not inside a block
/// package, where transactions are concatenated. This walks the prefix and
/// the typed RingCT sections instead. Zephyr accepts only
/// `RCTTypeBulletproofPlus` (and `RCTTypeNull` for coinbase) on version 2,
/// whose prunable layout is self delimiting.
fn skip_transaction(r: &mut Reader<'_>) -> Result<(), CodecError> {
    let prefix = TransactionPrefix::read(r)?;
    if prefix.version == 1 {
        for input in &prefix.vin {
            let count = input.signature_count();
            let bytes = count.checked_mul(64).ok_or(CodecError::LengthOverflow)?;
            r.read_bytes(bytes)?;
        }
        return Ok(());
    }
    if prefix.vin.is_empty() {
        return Ok(());
    }
    let ring_size = match prefix.vin.first() {
        Some(TxIn::Key { key_offsets, .. }) => key_offsets.len(),
        _ => 0,
    };
    let conversion = prefix.amount_burnt > 0 && prefix.amount_minted > 0;
    let rct_type = r.rest().first().copied().ok_or(CodecError::UnexpectedEof)?;
    if rct_type != RctType::Null as u8 && rct_type != RctType::BulletproofPlus as u8 {
        return Err(CodecError::UnknownVariantTag(rct_type));
    }
    RctSig::read(
        r,
        prefix.vin.len(),
        prefix.vout.len(),
        ring_size,
        conversion,
    )?;
    Ok(())
}

/// A streaming `blockchain.raw` reader.
#[derive(Debug)]
pub struct BootstrapReader<R> {
    input: R,
    header: BootstrapHeader,
    offset: u64,
    next_height: u64,
    chunk: Vec<u8>,
}

impl<R: Read> BootstrapReader<R> {
    /// Read and check the file header.
    pub fn new(mut input: R) -> Result<Self, BootstrapError> {
        let header = BootstrapHeader::read(&mut input)?;
        Ok(Self {
            input,
            offset: header.first_chunk_offset(),
            next_height: header.blocks_info.block_first,
            header,
            chunk: Vec::new(),
        })
    }

    /// The decoded header.
    #[must_use]
    pub fn header(&self) -> &BootstrapHeader {
        &self.header
    }

    /// Height of the block in the next chunk.
    #[must_use]
    pub fn next_height(&self) -> u64 {
        self.next_height
    }

    /// Current file offset.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Read the next chunk. Returns `None` at a clean end of file, exactly
    /// on a chunk boundary, and the block height with the raw chunk bytes
    /// otherwise. The returned slice is valid until the next call.
    pub fn next_chunk(&mut self) -> Result<Option<(u64, &[u8])>, BootstrapError> {
        let mut size = [0_u8; 4];
        let filled = read_up_to(&mut self.input, &mut size)?;
        if filled == 0 {
            return Ok(None);
        }
        if filled < size.len() {
            return Err(BootstrapError::Truncated {
                offset: self.offset + filled as u64,
                missing: (size.len() - filled) as u64,
            });
        }
        let size = u32::from_le_bytes(size);
        if size == 0 {
            return Err(BootstrapError::EmptyChunk {
                offset: self.offset,
            });
        }
        if size > BUFFER_SIZE {
            return Err(BootstrapError::ChunkTooLarge {
                size,
                offset: self.offset,
            });
        }
        let body_offset = self.offset + 4;
        self.chunk.resize(size as usize, 0);
        read_exact_at(&mut self.input, &mut self.chunk, body_offset)?;
        self.offset = body_offset + u64::from(size);
        let height = self.next_height;
        self.next_height = self.next_height.saturating_add(NUM_BLOCKS_PER_CHUNK);
        Ok(Some((height, &self.chunk)))
    }

    /// Read and decode the next block package.
    pub fn next_package(&mut self) -> Result<Option<(u64, BlockPackage)>, BootstrapError> {
        let major_version = self.header.file_info.major_version;
        match self.next_chunk()? {
            None => Ok(None),
            Some((height, chunk)) => {
                let package = BlockPackage::decode(chunk, major_version, height)?;
                Ok(Some((height, package)))
            }
        }
    }
}

/// A `blockchain.raw` writer producing the `BootstrapFile` layout, for tests
/// and for exporting a chain to the C++ importer.
#[derive(Debug)]
pub struct BootstrapWriter<W> {
    output: W,
}

impl<W: Write> BootstrapWriter<W> {
    /// Write the magic and the header for `block_first ..= block_last`.
    pub fn new(mut output: W, block_first: u64, block_last: u64) -> Result<Self, BootstrapError> {
        output.write_all(&BootstrapHeader::new(block_first, block_last).to_bytes()?)?;
        Ok(Self { output })
    }

    /// Append one chunk holding `package` (`flush_chunk`).
    pub fn write_package(&mut self, package: &BlockPackage) -> Result<(), BootstrapError> {
        let bytes = package.encode();
        let size = u32::try_from(bytes.len())
            .ok()
            .filter(|size| *size <= BUFFER_SIZE)
            .ok_or(BootstrapError::ChunkTooLarge {
                size: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                offset: 0,
            })?;
        self.output.write_all(&size.to_le_bytes())?;
        self.output.write_all(&bytes)?;
        Ok(())
    }

    /// Flush and return the underlying writer.
    pub fn finish(mut self) -> Result<W, BootstrapError> {
        self.output.flush()?;
        Ok(self.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_matches_the_cpp_initialize_file_layout() {
        let bytes = BootstrapHeader::new(0, 41).to_bytes().unwrap();
        assert_eq!(bytes.len(), 4 + 1024);
        assert_eq!(&bytes[..4], &[0x86, 0x15, 0x72, 0x28]);
        // file_info: length 4, {1, 0, varint 1024 = 0x80 0x08}.
        assert_eq!(&bytes[4..8], &4_u32.to_le_bytes());
        assert_eq!(&bytes[8..12], &[1, 0, 0x80, 0x08]);
        // blocks_info: length 3, {0, 41, 0}.
        assert_eq!(&bytes[12..16], &3_u32.to_le_bytes());
        assert_eq!(&bytes[16..19], &[0, 41, 0]);
        assert!(bytes[19..].iter().all(|byte| *byte == 0));
        let header = BootstrapHeader::read(&mut bytes.as_slice()).unwrap();
        assert_eq!(header, BootstrapHeader::new(0, 41));
    }

    #[test]
    fn version_zero_packages_carry_a_single_varint_difficulty() {
        let block = crate::storage::NodeStore::in_memory()
            .and_then(|store| {
                store.seed_genesis(zephyr_primitives::Network::Fakechain)?;
                store.get_block(0)
            })
            .unwrap();
        let mut chunk = block.clone();
        chunk.extend_from_slice(&[0, 5, 0x80, 0x01, 9]);
        let package = BlockPackage::decode(&chunk, 0, 0).unwrap();
        assert_eq!(package.block_blob, block);
        assert_eq!(package.block_weight, 5);
        assert_eq!(package.cumulative_difficulty, 128);
        assert_eq!(package.coins_generated, 9);
        // The same bytes are one varint short as a version 1 package.
        assert!(BlockPackage::decode(&chunk, 1, 0).is_err());
    }
}
