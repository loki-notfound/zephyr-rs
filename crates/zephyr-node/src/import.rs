//! `zephyrd-rs import-raw`: migrate a C++ `blockchain.raw` into `chain.redb`.
//!
//! Every block of the bootstrap file goes through [`BlockCommitter`], the
//! same single block path Levin sync uses, so an imported store is
//! indistinguishable from a synced one: blocks, headers, cumulative
//! difficulty, pricing records, reserve snapshots, the RingCT output index,
//! and spent key images are all written by [`NodeStore::commit_block`].
//!
//! * [`ImportMode::Verify`] applies the full production consensus policy,
//!   including RandomX proof of work in a `randomx` build.
//! * [`ImportMode::Trusted`] is for a file the operator exported from their
//!   own C++ node. It skips the proof of work and the RingCT cryptography
//!   ([`crate::ValidatorConfig::trusted_import`]) and keeps every structural
//!   rule: block id, parent linkage, height continuity, coinbase, pricing
//!   records, reserve accounting, ring member resolution, and key images.
//!
//! In both modes the block package metadata is an independent cross check:
//! the computed block weight (the `get_transaction_weight` sum), cumulative
//! difficulty, and `already_generated_coins` must equal the values the C++
//! node exported.
//!
//! Blocks are committed in batches of `batch_size`: each block is an atomic
//! non durable redb commit, and every batch ends with one durable commit. A
//! crash rolls the store back to the last durable batch, which is always a
//! valid chain prefix. A rerun skips every height already stored after
//! checking that the file block at that height has the stored id, starting
//! with the genesis block, and resumes at the first missing height.
#![forbid(unsafe_code)]

use std::io::Read;
use std::time::{Duration, Instant};

use thiserror::Error;
use zephyr_primitives::{Network, TxIn};

use crate::bootstrap::{BlockPackage, BootstrapError, BootstrapReader};
use crate::checkpoints::Checkpoints;
use crate::p2p::{BlockCommitter, P2pError};
use crate::storage::{to_hex, Hash32, NodeError, NodeStore};
use crate::validator::SharedPowVerifier;

/// The default number of blocks per durable commit.
pub const DEFAULT_BATCH_SIZE: u64 = 1000;

/// How blocks of a bootstrap file are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportMode {
    /// Full consensus validation, and proof of work when a backend is
    /// installed.
    #[default]
    Verify,
    /// Skip proof of work and RingCT cryptography for a locally exported
    /// file.
    Trusted,
}

/// Import options.
#[derive(Clone)]
pub struct ImportOptions {
    /// Network of the bootstrap file and the store.
    pub network: Network,
    /// Verification mode.
    pub mode: ImportMode,
    /// Blocks per durable commit, at least one.
    pub batch_size: u64,
    /// Fixed difficulty, test networks only.
    pub fixed_difficulty: Option<u64>,
    /// Proof of work backend for [`ImportMode::Verify`].
    pub pow: Option<SharedPowVerifier>,
    /// Minimum time between progress callbacks.
    pub progress_interval: Duration,
    /// Consensus checkpoints every imported block must match, in both
    /// modes. [`Self::new`] loads the hardcoded table of the network.
    pub checkpoints: Checkpoints,
}

impl core::fmt::Debug for ImportOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImportOptions")
            .field("network", &self.network)
            .field("mode", &self.mode)
            .field("batch_size", &self.batch_size)
            .field("fixed_difficulty", &self.fixed_difficulty)
            .field("pow", &self.pow.is_some())
            .field("progress_interval", &self.progress_interval)
            .field("checkpoints", &self.checkpoints.len())
            .finish()
    }
}

impl ImportOptions {
    /// Verified import with the default batch size and no PoW backend.
    #[must_use]
    pub fn new(network: Network) -> Self {
        Self {
            network,
            mode: ImportMode::Verify,
            batch_size: DEFAULT_BATCH_SIZE,
            fixed_difficulty: None,
            pow: None,
            progress_interval: Duration::from_secs(10),
            checkpoints: Checkpoints::for_network(network),
        }
    }
}

/// A progress sample.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ImportProgress {
    /// Height of the last block handled.
    pub height: u64,
    /// Blocks committed so far in this run.
    pub imported: u64,
    /// Stored blocks skipped after an id check.
    pub skipped: u64,
    /// Time since the import started.
    pub elapsed: Duration,
    /// Committed blocks per second in this run.
    pub blocks_per_second: f64,
}

/// The outcome of a completed import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Height of the first block in the file.
    pub first_height: u64,
    /// Stored blocks skipped after an id check.
    pub skipped: u64,
    /// Blocks committed in this run.
    pub imported: u64,
    /// Durable commits made.
    pub batches: u64,
    /// The store tip after the import.
    pub tip: (u64, Hash32),
    /// Whether proof of work was verified for the committed blocks.
    pub pow_checked: bool,
}

/// Errors raised by [`import_raw`]. Blocks committed before the error stay
/// in the store, durably, as a valid chain prefix.
#[derive(Debug, Error)]
pub enum ImportError {
    /// The bootstrap file is malformed.
    #[error(transparent)]
    Bootstrap(#[from] BootstrapError),
    /// A block failed validation.
    #[error(transparent)]
    Block(#[from] P2pError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] NodeError),
    /// The options are inconsistent.
    #[error("invalid import options: {0}")]
    Options(String),
    /// The store belongs to another network.
    #[error("the chain store belongs to {stored}, not {requested}")]
    WrongNetwork {
        /// Network recorded in the store.
        stored: Network,
        /// Requested network.
        requested: Network,
    },
    /// The file starts above the stored tip, leaving a gap.
    #[error("bootstrap file starts at height {first}, but the store ends at height {tip}")]
    Gap {
        /// First height in the file.
        first: u64,
        /// Stored tip height.
        tip: u64,
    },
    /// A file block at a stored height has another id.
    #[error("block at height {height} is {file} in the file but {stored} in the store")]
    StoredHashMismatch {
        /// Height of the mismatch.
        height: u64,
        /// Id of the file block.
        file: String,
        /// Id of the stored block.
        stored: String,
    },
    /// The file block does not continue the chain.
    #[error("invalid block at height {height}: {reason}")]
    InvalidBlock {
        /// Height of the block.
        height: u64,
        /// Reason.
        reason: String,
    },
}

/// Import a `blockchain.raw` stream into `store`.
///
/// `progress` is called at most once per `options.progress_interval`, and
/// once more at the end.
pub fn import_raw(
    store: &NodeStore,
    input: impl Read,
    options: &ImportOptions,
    progress: &mut dyn FnMut(&ImportProgress),
) -> Result<ImportReport, ImportError> {
    if options.batch_size == 0 {
        return Err(ImportError::Options(
            "the batch size must be at least one".to_owned(),
        ));
    }
    if options.fixed_difficulty.is_some() && options.network == Network::Mainnet {
        return Err(ImportError::Options(
            "a fixed difficulty is only allowed on testnet, stagenet, or fakechain".to_owned(),
        ));
    }
    let verify = options.mode == ImportMode::Verify;
    if verify && cfg!(feature = "pow-verify") && options.pow.is_none() {
        return Err(ImportError::Options(
            "this build verifies proof of work but no backend is installed".to_owned(),
        ));
    }
    match store.network()? {
        Some(stored) if stored != options.network => {
            return Err(ImportError::WrongNetwork {
                stored,
                requested: options.network,
            });
        }
        Some(_) => {}
        None => store.set_network(options.network)?,
    }
    store.seed_genesis(options.network)?;

    let reader = BootstrapReader::new(input)?;
    let committer = BlockCommitter {
        network: options.network,
        fixed_difficulty: options.fixed_difficulty,
        pow: if verify { options.pow.clone() } else { None },
        trusted_import: !verify,
        checkpoints: options.checkpoints.clone(),
    };

    store.set_deferred_durability(true);
    let mut run = ImportRun {
        store,
        options,
        committer,
        started: Instant::now(),
        last_progress: Instant::now(),
        report: ImportReport {
            first_height: reader.header().blocks_info.block_first,
            skipped: 0,
            imported: 0,
            batches: 0,
            tip: store.tip()?.unwrap_or((0, [0; 32])),
            pow_checked: false,
        },
        pending: 0,
    };
    let result = run.import(reader, progress);
    // Persist every block committed before a failure too: each is fully
    // validated, so the durable store is always a valid prefix to resume.
    store.set_deferred_durability(false);
    let flushed = if run.pending > 0 {
        store.flush_durable().map(|()| run.report.batches += 1)
    } else {
        Ok(())
    };
    result?;
    flushed?;
    run.report.tip = store.tip()?.unwrap_or((0, [0; 32]));
    run.report.pow_checked =
        verify && cfg!(feature = "pow-verify") && options.pow.is_some() && run.report.imported > 0;
    progress(&run.sample(run.report.tip.0));
    Ok(run.report)
}

struct ImportRun<'a> {
    store: &'a NodeStore,
    options: &'a ImportOptions,
    committer: BlockCommitter,
    started: Instant,
    last_progress: Instant,
    report: ImportReport,
    pending: u64,
}

impl ImportRun<'_> {
    fn import<R: Read>(
        &mut self,
        mut reader: BootstrapReader<R>,
        progress: &mut dyn FnMut(&ImportProgress),
    ) -> Result<(), ImportError> {
        let (tip_height, _) = self
            .store
            .tip()?
            .ok_or_else(|| NodeError::NotFound("genesis block".to_owned()))?;
        let first = reader.header().blocks_info.block_first;
        if first > tip_height + 1 {
            return Err(ImportError::Gap {
                first,
                tip: tip_height,
            });
        }
        let major_version = reader.header().file_info.major_version;

        while let Some((height, chunk)) = reader.next_chunk()? {
            if height <= tip_height {
                let block = BlockPackage::decode_block(chunk, height)?;
                let stored = self.store.get_block_hash(height)?;
                if block.id() != stored {
                    return Err(ImportError::StoredHashMismatch {
                        height,
                        file: to_hex(&block.id()),
                        stored: to_hex(&stored),
                    });
                }
                self.report.skipped += 1;
            } else {
                let package = BlockPackage::decode(chunk, major_version, height)?;
                self.commit(height, &package)?;
            }
            if self.last_progress.elapsed() >= self.options.progress_interval {
                self.last_progress = Instant::now();
                progress(&self.sample(height));
            }
        }
        Ok(())
    }

    fn commit(&mut self, height: u64, package: &BlockPackage) -> Result<(), ImportError> {
        let invalid = |reason: String| ImportError::InvalidBlock { height, reason };
        // Height continuity: the coinbase names the height the file puts
        // the block at, and that height extends the store tip.
        match package.block.miner_tx.prefix.vin.first() {
            Some(TxIn::Gen { height: coinbase }) if *coinbase == height => {}
            Some(TxIn::Gen { height: coinbase }) => {
                return Err(invalid(format!("coinbase names height {coinbase}")));
            }
            _ => {
                return Err(invalid(
                    "the miner transaction has no coinbase input".to_owned(),
                ))
            }
        }
        let (tip_height, tip_hash) = self
            .store
            .tip()?
            .ok_or_else(|| NodeError::NotFound("genesis block".to_owned()))?;
        if tip_height + 1 != height {
            return Err(invalid(format!("the store tip is at height {tip_height}")));
        }
        if package.block.header.prev_id != tip_hash {
            return Err(invalid(format!(
                "previous id {} does not match the stored tip {}",
                to_hex(&package.block.header.prev_id),
                to_hex(&tip_hash)
            )));
        }

        let record =
            self.committer
                .prepare(self.store, None, &package.block_blob, &package.tx_blobs)?;
        // The exporter writes `get_block_weight(height)` of the source chain,
        // the exact `get_transaction_weight` sum. A different recomputed
        // weight means the median windows (and so the reward penalty of a
        // later block) would drift from the source chain: fail closed.
        if record.block_weight != package.block_weight {
            return Err(invalid(format!(
                "block weight {} differs from the exported {}",
                record.block_weight, package.block_weight
            )));
        }
        if record.cumulative_difficulty != package.cumulative_difficulty {
            return Err(invalid(format!(
                "cumulative difficulty {} differs from the exported {}",
                record.cumulative_difficulty, package.cumulative_difficulty
            )));
        }
        if let Some(reserve) = &record.reserve {
            if reserve.already_generated_coins != package.coins_generated {
                return Err(invalid(format!(
                    "already generated coins {} differ from the exported {}",
                    reserve.already_generated_coins, package.coins_generated
                )));
            }
        }
        self.store.commit_block(&record)?;
        self.report.imported += 1;
        self.pending += 1;
        if self.pending >= self.options.batch_size {
            self.store.flush_durable()?;
            self.report.batches += 1;
            self.pending = 0;
        }
        Ok(())
    }

    fn sample(&self, height: u64) -> ImportProgress {
        let elapsed = self.started.elapsed();
        let seconds = elapsed.as_secs_f64();
        ImportProgress {
            height,
            imported: self.report.imported,
            skipped: self.report.skipped,
            elapsed,
            blocks_per_second: if seconds > 0.0 {
                self.report.imported as f64 / seconds
            } else {
                0.0
            },
        }
    }
}
