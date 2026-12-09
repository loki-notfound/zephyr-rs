//! The wallet service behind the JSON-RPC methods: keys, subaddress
//! accounts, chain refresh, history, and transaction submission.
//!
//! Chain access goes through the [`Daemon`] trait so the service can run
//! against C++ `zephyrd` ([`crate::daemon::DaemonClient`]) or an in-memory
//! chain in tests.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zephyr_crypto::{
    check_key, encrypt_payment_id, from_hex, public_key_from_secret, to_hex, Address, AddressKind,
    Hash, PublicKey, SecretKey,
};
use zephyr_djed::CirculatingSupply;
use zephyr_oracle::PricingRecord;
use zephyr_primitives::types::{Block, Transaction};
use zephyr_primitives::{Asset, Network, Reader, AUDIT_FORK_HEIGHT};
use zephyr_wallet::{
    transaction_key_images, BalanceTracker, BuiltTransaction, ConversionContext, Destination,
    FeeParams, OutputSource, OwnedOutput, RingMember, ScannableTransaction, TransferKind,
    TransferRecord, TransferRequest, TxBuilder, WalletError, WalletScanner, WalletStore,
    DEFAULT_RING_SIZE,
};
use zephyr_wallet::{verify_pricing_history, verify_pricing_record};

use crate::daemon::{
    BlocksResponse, DaemonError, DaemonInfo, DaemonTransaction, FeeEstimate, OutputDistribution,
    OutputKey, OutputQuery, SendRawTransactionResponse,
};

/// `wallet2` subaddress lookahead: accounts.
pub const SUBADDRESS_LOOKAHEAD_MAJOR: u32 = 50;
/// `wallet2` subaddress lookahead: addresses per account.
pub const SUBADDRESS_LOOKAHEAD_MINOR: u32 = 200;
/// `FEE_ESTIMATE_GRACE_BLOCKS`.
pub const FEE_ESTIMATE_GRACE_BLOCKS: u64 = 10;
/// Default ceiling on the per-byte fee a daemon may ask for: 100 times
/// `FEE_PER_BYTE`. Honest `get_fee_estimate` answers sit far below it at
/// every priority; a hostile daemon cannot make a transfer burn more.
pub const DEFAULT_MAX_FEE_PER_BYTE: u64 = 100 * zephyr_wallet::tx_builder::FEE_PER_BYTE;
/// `get_fee_quantization_mask`: `10^(CRYPTONOTE_DISPLAY_DECIMAL_POINT -
/// PER_KB_FEE_QUANTIZATION_DECIMALS)`, a constant in C++. A larger mask
/// would round every fee up to a hostile daemon's chosen step.
pub const MAX_FEE_QUANTIZATION_MASK: u64 = 10_000;

/// Chain access used by the wallet.
pub trait Daemon: Send {
    /// `/get_info`.
    fn get_info(&self) -> Result<DaemonInfo, DaemonError>;
    /// `hard_fork_info` version.
    fn hard_fork_version(&self) -> Result<u8, DaemonError>;
    /// `get_fee_estimate`.
    fn fee_estimate(&self) -> Result<FeeEstimate, DaemonError>;
    /// Block id at `height` (for the genesis anchor).
    fn block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError>;
    /// `/get_blocks.bin`.
    fn get_blocks(
        &self,
        block_ids: Vec<[u8; 32]>,
        start_height: u64,
    ) -> Result<BlocksResponse, DaemonError>;
    /// `/get_hashes.bin`.
    fn get_hashes(
        &self,
        block_ids: Vec<[u8; 32]>,
        start_height: u64,
    ) -> Result<(Vec<[u8; 32]>, u64), DaemonError>;
    /// `get_output_distribution` for amount zero.
    fn output_distribution(
        &self,
        asset: &str,
        from_height: u64,
    ) -> Result<OutputDistribution, DaemonError>;
    /// `/get_outs.bin` with asset-specific indices.
    fn get_outs(&self, asset: &str, outputs: &[OutputQuery])
        -> Result<Vec<OutputKey>, DaemonError>;
    /// Pricing record and hard fork at `height`.
    fn pricing_record(&self, height: u64) -> Result<(PricingRecord, u8), DaemonError>;
    /// `get_circulating_supply`.
    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError>;
    /// `get_pricing_record_history`.
    fn pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError>;
    /// `/send_raw_transaction`.
    fn send_raw_transaction(
        &self,
        tx_hex: &str,
        do_not_relay: bool,
    ) -> Result<SendRawTransactionResponse, DaemonError>;
    /// `/gettransactions`.
    fn get_transactions(&self, txids: &[String]) -> Result<Vec<DaemonTransaction>, DaemonError>;
}

impl Daemon for crate::daemon::DaemonClient {
    fn get_info(&self) -> Result<DaemonInfo, DaemonError> {
        Self::get_info(self)
    }
    fn hard_fork_version(&self) -> Result<u8, DaemonError> {
        Self::hard_fork_version(self)
    }
    fn fee_estimate(&self) -> Result<FeeEstimate, DaemonError> {
        Self::get_fee_estimate(self, FEE_ESTIMATE_GRACE_BLOCKS)
    }
    fn block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        Self::get_block_hash(self, height)
    }
    fn get_blocks(
        &self,
        block_ids: Vec<[u8; 32]>,
        start_height: u64,
    ) -> Result<BlocksResponse, DaemonError> {
        Self::get_blocks(self, block_ids, start_height)
    }
    fn get_hashes(
        &self,
        block_ids: Vec<[u8; 32]>,
        start_height: u64,
    ) -> Result<(Vec<[u8; 32]>, u64), DaemonError> {
        let response = Self::get_hashes(self, block_ids, start_height)?;
        Ok((response.block_ids, response.start_height))
    }
    fn output_distribution(
        &self,
        asset: &str,
        from_height: u64,
    ) -> Result<OutputDistribution, DaemonError> {
        Self::get_output_distribution(self, asset, from_height, 0)
    }
    fn get_outs(
        &self,
        asset: &str,
        outputs: &[OutputQuery],
    ) -> Result<Vec<OutputKey>, DaemonError> {
        Self::get_outs(self, asset, outputs)
    }
    fn pricing_record(&self, height: u64) -> Result<(PricingRecord, u8), DaemonError> {
        Self::get_pricing_record(self, height)
    }
    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        Self::get_circulating_supply(self)
    }
    fn pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError> {
        Self::get_pricing_record_history(self)
    }
    fn send_raw_transaction(
        &self,
        tx_hex: &str,
        do_not_relay: bool,
    ) -> Result<SendRawTransactionResponse, DaemonError> {
        Self::send_raw_transaction(self, tx_hex, do_not_relay)
    }
    fn get_transactions(&self, txids: &[String]) -> Result<Vec<DaemonTransaction>, DaemonError> {
        Self::get_transactions(self, txids)
    }
}

/// Service-level error carrying a C++ wallet RPC error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError {
    /// `WALLET_RPC_ERROR_CODE_*`.
    pub code: i64,
    /// Human readable message.
    pub message: String,
}

impl ServiceError {
    /// Build an error.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// `wallet_rpc_server_error_codes.h`.
pub mod codes {
    #![allow(missing_docs)]
    pub const UNKNOWN_ERROR: i64 = -1;
    pub const WRONG_ADDRESS: i64 = -2;
    pub const DAEMON_IS_BUSY: i64 = -3;
    pub const GENERIC_TRANSFER_ERROR: i64 = -4;
    pub const WRONG_PAYMENT_ID: i64 = -5;
    pub const DENIED: i64 = -7;
    pub const WRONG_TXID: i64 = -8;
    pub const WRONG_INDEX: i64 = -12;
    pub const NOT_OPEN: i64 = -13;
    pub const ACCOUNT_INDEX_OUT_OF_BOUNDS: i64 = -14;
    pub const ADDRESS_INDEX_OUT_OF_BOUNDS: i64 = -15;
    pub const TX_NOT_POSSIBLE: i64 = -16;
    pub const NOT_ENOUGH_MONEY: i64 = -17;
    pub const TX_TOO_LARGE: i64 = -18;
    pub const NOT_ENOUGH_OUTS_TO_MIX: i64 = -19;
    pub const ZERO_DESTINATION: i64 = -20;
    pub const NO_TXKEY: i64 = -24;
    pub const WRONG_KEY: i64 = -25;
    pub const WATCH_ONLY: i64 = -29;
    pub const NOT_ENOUGH_UNLOCKED_MONEY: i64 = -37;
    pub const NO_DAEMON_CONNECTION: i64 = -38;
    pub const NON_DETERMINISTIC: i64 = -43;
    pub const ZERO_AMOUNT: i64 = -46;
}

impl From<DaemonError> for ServiceError {
    fn from(error: DaemonError) -> Self {
        let code = match error {
            DaemonError::Io(_) | DaemonError::Timeout | DaemonError::Url(_) => {
                codes::NO_DAEMON_CONNECTION
            }
            _ => codes::UNKNOWN_ERROR,
        };
        Self::new(code, error.to_string())
    }
}

/// Map a builder failure onto the code `handle_rpc_exception` would pick.
fn transfer_error(error: &WalletError) -> ServiceError {
    let message = error.to_string();
    let code = if matches!(error, WalletError::ViewOnlyWallet) {
        codes::WATCH_ONLY
    } else if message.contains("not enough unlocked money") {
        codes::NOT_ENOUGH_UNLOCKED_MONEY
    } else if message.contains("not enough money") {
        codes::NOT_ENOUGH_MONEY
    } else if message.contains("outputs to mix") {
        codes::NOT_ENOUGH_OUTS_TO_MIX
    } else if message.contains("too big") {
        codes::TX_TOO_LARGE
    } else if message.contains("zero amount") {
        codes::ZERO_AMOUNT
    } else if message.contains("payment id") {
        codes::WRONG_PAYMENT_ID
    } else {
        codes::GENERIC_TRANSFER_ERROR
    };
    ServiceError::new(code, message)
}

fn wallet_error(error: &WalletError) -> ServiceError {
    ServiceError::new(codes::UNKNOWN_ERROR, error.to_string())
}

/// A daemon pricing record that failed oracle verification (`Z4`).
fn untrusted_pricing(error: &WalletError) -> ServiceError {
    ServiceError::new(codes::GENERIC_TRANSFER_ERROR, error.to_string())
}

/// Incoming totals per (asset, subaddress): sum and individual amounts.
type IncomingTotals = BTreeMap<(Asset, (u32, u32)), (u64, Vec<u64>)>;

/// Persisted service state, stored as the wallet file's metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceState {
    /// Hex block ids from height 0, the `m_blockchain` of wallet2.
    pub block_ids: Vec<String>,
    /// Subaddress labels per account, `[major][minor]`.
    pub accounts: Vec<Vec<String>>,
    /// Account tags, one per account.
    #[serde(default)]
    pub account_tags: Vec<String>,
    /// Last miner reward in ZPH atomic units.
    #[serde(default)]
    pub last_block_reward: u64,
    /// Daemon adjusted time at the last refresh.
    #[serde(default)]
    pub adjusted_time: u64,
}

/// Wallet secret keys.
#[derive(Clone)]
pub struct WalletKeys {
    /// Network.
    pub network: Network,
    /// Spend secret, `None` for a view-only wallet.
    pub spend_secret: Option<SecretKey>,
    /// View secret.
    pub view_secret: SecretKey,
    /// Spend public key (needed for view-only wallets).
    pub spend_public: PublicKey,
}

impl core::fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalletKeys")
            .field("network", &self.network)
            .field("spend_public", &self.spend_public)
            .finish_non_exhaustive()
    }
}

/// A wallet RPC history entry with derived fields.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// The persisted record.
    pub record: TransferRecord,
    /// `wallet_height - height` for confirmed entries.
    pub confirmations: u64,
    /// `ceil(amount / last_block_reward)`.
    pub suggested_confirmations_threshold: u64,
    /// Whether the funds are still locked.
    pub locked: bool,
}

/// Balance of one subaddress.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubaddressBalance {
    /// Total.
    pub balance: u64,
    /// Unlocked.
    pub unlocked: u64,
    /// Unspent output count.
    pub outputs: u64,
    /// Blocks until all funds unlock.
    pub blocks_to_unlock: u64,
    /// Seconds until timestamp-locked funds unlock.
    pub time_to_unlock: u64,
}

/// The open wallet.
pub struct WalletService {
    keys: WalletKeys,
    scanner: WalletScanner,
    store: WalletStore,
    state: ServiceState,
    daemon: Box<dyn Daemon>,
    /// `--restricted-rpc`: spending, key export, and state-changing methods
    /// are denied (see [`crate::rpc::RESTRICTED_METHODS`]).
    pub restricted: bool,
    /// Highest per-byte fee accepted from the daemon's fee estimate.
    pub max_fee_per_byte: u64,
    /// PEM oracle public key that daemon pricing records must verify
    /// against (`Z4`). Pinned to the network configuration on open; only a
    /// private devnet with its own oracle replaces it.
    pub oracle_public_key: String,
}

/// Adapter from [`Daemon`] to the builder's [`OutputSource`].
struct DaemonOutputs<'a>(&'a dyn Daemon);

impl OutputSource for DaemonOutputs<'_> {
    fn rct_offsets(&mut self, asset: Asset) -> Result<Vec<u64>, WalletError> {
        // get_rct_distribution: post-audit tickers start at AUDIT_FORK_HEIGHT.
        let distribution = self
            .0
            .output_distribution(asset.ticker(), AUDIT_FORK_HEIGHT)
            .map_err(|error| {
                WalletError::TxBuilder(format!("Could not obtain output distribution: {error}"))
            })?;
        if distribution.amount != 0 {
            return Err(WalletError::TxBuilder(
                "results are not for amount 0".to_owned(),
            ));
        }
        Ok(distribution.cumulative())
    }

    fn ring_members(
        &mut self,
        asset: Asset,
        asset_indices: &[u64],
    ) -> Result<Vec<RingMember>, WalletError> {
        let queries: Vec<OutputQuery> = asset_indices
            .iter()
            .map(|index| OutputQuery {
                amount: 0,
                index: *index,
                is_global_out: false,
            })
            .collect();
        let outs = self
            .0
            .get_outs(asset.ticker(), &queries)
            .map_err(|error| WalletError::TxBuilder(format!("get_outs: {error}")))?;
        Ok(outs
            .into_iter()
            .map(|out| RingMember {
                global_index: out.output_id,
                key: PublicKey(out.key),
                commitment: PublicKey(out.mask),
                unlocked: out.unlocked,
            })
            .collect())
    }
}

fn hex32(value: &str) -> Option<[u8; 32]> {
    from_hex(value).ok()?.try_into().ok()
}

impl WalletService {
    /// Open (or create) a **plaintext** wallet file at `path`. Production
    /// wallets use [`Self::open_encrypted`]; the binary only takes this path
    /// with `--allow-plaintext-wallet`.
    pub fn open_plaintext(
        keys: WalletKeys,
        path: PathBuf,
        daemon: Box<dyn Daemon>,
    ) -> Result<Self, ServiceError> {
        let store = WalletStore::open(path).map_err(|error| wallet_error(&error))?;
        Self::open_store(keys, store, daemon)
    }

    /// Open (or create) a wallet file at `path` sealed with `passphrase`
    /// (`Z3`). A legacy plaintext file is sealed by the next store.
    pub fn open_encrypted(
        keys: WalletKeys,
        path: PathBuf,
        passphrase: &[u8],
        daemon: Box<dyn Daemon>,
    ) -> Result<Self, ServiceError> {
        let store =
            WalletStore::open_encrypted(path, passphrase).map_err(|error| wallet_error(&error))?;
        Self::open_store(keys, store, daemon)
    }

    /// Whether the wallet file is sealed on every store.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.store.is_encrypted()
    }

    /// Whether the wallet was opened from a legacy plaintext file that the
    /// next store seals.
    #[must_use]
    pub const fn migrated_from_plaintext(&self) -> bool {
        self.store.migrated_from_plaintext()
    }

    /// Open the wallet around an already opened [`WalletStore`].
    pub fn open_store(
        keys: WalletKeys,
        store: WalletStore,
        daemon: Box<dyn Daemon>,
    ) -> Result<Self, ServiceError> {
        let mut state: ServiceState = if store.metadata().is_null() {
            ServiceState::default()
        } else {
            serde_json::from_value(store.metadata().clone()).map_err(|error| {
                ServiceError::new(codes::UNKNOWN_ERROR, format!("wallet metadata: {error}"))
            })?
        };
        if state.accounts.is_empty() {
            state.accounts.push(vec!["Primary account".to_owned()]);
        }
        state
            .account_tags
            .resize(state.accounts.len(), String::new());
        if !check_key(&keys.spend_public) {
            return Err(ServiceError::new(
                codes::UNKNOWN_ERROR,
                "wallet spend public key is not a valid point",
            ));
        }
        let scanner = Self::build_scanner(&keys, &state);
        let oracle_public_key = keys.network.config().oracle_public_key.to_owned();
        Ok(Self {
            keys,
            scanner,
            store,
            state,
            daemon,
            restricted: false,
            max_fee_per_byte: DEFAULT_MAX_FEE_PER_BYTE,
            oracle_public_key,
        })
    }

    /// True in `--restricted-rpc` mode.
    #[must_use]
    pub const fn is_restricted(&self) -> bool {
        self.restricted
    }

    /// Lookahead accounts scanned for: the created ones plus 50.
    fn lookahead_majors(state: &ServiceState) -> u32 {
        (state.accounts.len() as u32).max(1) + SUBADDRESS_LOOKAHEAD_MAJOR
    }

    /// Lookahead minor indexes scanned for in `major`: created plus 200.
    fn lookahead_minors(state: &ServiceState, major: u32) -> u32 {
        let created = state.accounts.get(major as usize).map_or(0, Vec::len) as u32;
        created.max(1) + SUBADDRESS_LOOKAHEAD_MINOR
    }

    /// Register only the subaddresses the lookahead gained since `before`
    /// (the `(majors, minors per major)` of the previous state). Growing the
    /// lookahead costs one derivation per new index, never a rebuild of the
    /// whole table, so `create_address` with a large count stays linear.
    fn extend_lookahead(&mut self, before: &(u32, Vec<u32>)) {
        let (old_majors, old_minors) = before;
        for major in 0..Self::lookahead_majors(&self.state) {
            let from = if major < *old_majors {
                old_minors.get(major as usize).copied().unwrap_or(0)
            } else {
                0
            };
            for minor in from..Self::lookahead_minors(&self.state, major) {
                let _ = self.scanner.register_subaddress(major, minor);
            }
        }
    }

    fn lookahead_snapshot(&self) -> (u32, Vec<u32>) {
        let majors = Self::lookahead_majors(&self.state);
        let minors = (0..majors)
            .map(|major| Self::lookahead_minors(&self.state, major))
            .collect();
        (majors, minors)
    }

    fn build_scanner(keys: &WalletKeys, state: &ServiceState) -> WalletScanner {
        let majors = Self::lookahead_majors(state);
        let mut indexes = Vec::new();
        for major in 0..majors {
            let minors = Self::lookahead_minors(state, major);
            for minor in 0..minors {
                if (major, minor) != (0, 0) {
                    indexes.push((major, minor));
                }
            }
        }
        match &keys.spend_secret {
            Some(spend) => WalletScanner::new_with_spend_key(
                keys.network,
                spend.clone(),
                keys.view_secret.clone(),
                &indexes,
            ),
            None => WalletScanner::new(
                keys.network,
                keys.spend_public,
                keys.view_secret.clone(),
                &indexes,
            ),
        }
    }

    /// Network of the wallet.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.keys.network
    }

    /// `get_blockchain_current_height`: the number of known block ids.
    #[must_use]
    pub fn height(&self) -> u64 {
        (self.state.block_ids.len() as u64).max(1)
    }

    /// Ledger access.
    #[must_use]
    pub const fn tracker(&self) -> &BalanceTracker {
        self.store.tracker()
    }

    /// Persist wallet state (`store`).
    pub fn store(&mut self) -> Result<(), ServiceError> {
        let metadata = serde_json::to_value(&self.state)
            .map_err(|error| ServiceError::new(codes::UNKNOWN_ERROR, error.to_string()))?;
        self.store.set_metadata(metadata);
        self.store.store().map_err(|error| wallet_error(&error))
    }

    /// Number of accounts.
    #[must_use]
    pub fn account_count(&self) -> u32 {
        self.state.accounts.len() as u32
    }

    /// Number of created subaddresses in `account`.
    pub fn subaddress_count(&self, account: u32) -> Result<u32, ServiceError> {
        self.state
            .accounts
            .get(account as usize)
            .map(|labels| labels.len() as u32)
            .ok_or_else(|| {
                ServiceError::new(
                    codes::ACCOUNT_INDEX_OUT_OF_BOUNDS,
                    "account index is out of bound",
                )
            })
    }

    /// Address for `(major, minor)`.
    #[must_use]
    pub fn address(&self, major: u32, minor: u32) -> Address {
        if (major, minor) == (0, 0) {
            return self.scanner.primary_address();
        }
        // `open` verified the spend public key, so derivation cannot fail;
        // the primary address is returned rather than panicking if it did.
        let Ok((spend, view)) = self.scanner.subaddress_keys(major, minor) else {
            return self.scanner.primary_address();
        };
        Address {
            network: self.keys.network,
            kind: AddressKind::Subaddress,
            spend,
            view,
            payment_id: None,
        }
    }

    /// Label of a subaddress.
    #[must_use]
    pub fn label(&self, major: u32, minor: u32) -> String {
        self.state
            .accounts
            .get(major as usize)
            .and_then(|labels| labels.get(minor as usize))
            .cloned()
            .unwrap_or_default()
    }

    /// Account tag.
    #[must_use]
    pub fn account_tag(&self, major: u32) -> String {
        self.state
            .account_tags
            .get(major as usize)
            .cloned()
            .unwrap_or_default()
    }

    /// Whether any output was received at the subaddress.
    #[must_use]
    pub fn subaddress_used(&self, major: u32, minor: u32) -> bool {
        self.tracker()
            .outputs()
            .any(|output| output.subaddress.unwrap_or((0, 0)) == (major, minor))
    }

    /// `add_subaddress`: append a labelled subaddress, returning its index.
    pub fn add_subaddress(&mut self, account: u32, label: &str) -> Result<u32, ServiceError> {
        let labels = self
            .state
            .accounts
            .get_mut(account as usize)
            .ok_or_else(|| {
                ServiceError::new(
                    codes::ACCOUNT_INDEX_OUT_OF_BOUNDS,
                    "account index is out of bound",
                )
            })?;
        let before_len = labels.len();
        labels.push(label.to_owned());
        let index = labels.len() as u32 - 1;
        // Only this account's lookahead grows, by at most one index.
        let created_before = (before_len as u32).max(1);
        let from = created_before + SUBADDRESS_LOOKAHEAD_MINOR;
        for minor in from..Self::lookahead_minors(&self.state, account) {
            let _ = self.scanner.register_subaddress(account, minor);
        }
        Ok(index)
    }

    /// Secret key export for `query_key`.
    pub fn query_key(&self, key_type: &str) -> Result<String, ServiceError> {
        if self.restricted {
            return Err(ServiceError::new(
                codes::DENIED,
                "Command unavailable in restricted mode.",
            ));
        }
        match key_type {
            "view_key" => Ok(to_hex(&self.keys.view_secret.0)),
            "spend_key" => self
                .keys
                .spend_secret
                .as_ref()
                .map(|secret| to_hex(&secret.0))
                .ok_or_else(|| {
                    ServiceError::new(
                        codes::WATCH_ONLY,
                        "The wallet is watch-only. Cannot retrieve spend key.",
                    )
                }),
            "mnemonic" => {
                if self.keys.spend_secret.is_none() {
                    return Err(ServiceError::new(
                        codes::WATCH_ONLY,
                        "The wallet is watch-only. Cannot retrieve seed.",
                    ));
                }
                Err(ServiceError::new(
                    codes::NON_DETERMINISTIC,
                    "The wallet is non-deterministic. Cannot display seed.",
                ))
            }
            other => Err(ServiceError::new(
                codes::UNKNOWN_ERROR,
                format!("key_type {other} not found"),
            )),
        }
    }

    fn short_chain_history(&self) -> Vec<[u8; 32]> {
        let ids: Vec<[u8; 32]> = self
            .state
            .block_ids
            .iter()
            .filter_map(|id| hex32(id))
            .collect();
        let size = ids.len();
        if size == 0 {
            return Vec::new();
        }
        let mut history = Vec::new();
        let mut back_offset = 1_usize;
        let mut multiplier = 1_usize;
        let mut base_included = false;
        let mut step = 0;
        while back_offset < size {
            history.push(ids[size - back_offset]);
            if size - back_offset == 0 {
                base_included = true;
            }
            if step < 10 {
                back_offset += 1;
            } else {
                multiplier *= 2;
                back_offset += multiplier;
            }
            step += 1;
        }
        if !base_included {
            history.push(ids[0]);
        }
        history
    }

    /// `refresh`: fetch and scan new blocks. Returns (blocks fetched,
    /// received money).
    pub fn refresh(&mut self, start_height: u64) -> Result<(u64, bool), ServiceError> {
        if self.state.block_ids.is_empty() {
            let genesis = self.daemon.block_hash(0)?;
            self.state.block_ids.push(to_hex(&genesis));
        }
        // Fast forward with hashes only up to the requested start height.
        while start_height > self.state.block_ids.len() as u64 {
            let (hashes, first) = self.daemon.get_hashes(self.short_chain_history(), 0)?;
            let before = self.state.block_ids.len();
            for (offset, hash) in hashes.iter().enumerate() {
                let height = first as usize + offset;
                if height >= start_height as usize {
                    break;
                }
                if height == self.state.block_ids.len() {
                    self.state.block_ids.push(to_hex(hash));
                }
            }
            if self.state.block_ids.len() == before {
                break;
            }
        }
        if let Ok(info) = self.daemon.get_info() {
            self.state.adjusted_time = info.adjusted_time;
        }
        let mut fetched = 0_u64;
        let mut received = false;
        loop {
            let response = self.daemon.get_blocks(self.short_chain_history(), 0)?;
            let processed = self.process_blocks(&response, &mut received)?;
            fetched += processed;
            if processed == 0 {
                break;
            }
        }
        self.expire_pending_spends();
        Ok((fetched, received))
    }

    /// Release the inputs of submitted transactions that never confirmed.
    ///
    /// A spend unconfirmed for [`zephyr_wallet::PENDING_SPEND_EXPIRY_BLOCKS`]
    /// is checked with the daemon. When the daemon no longer knows the
    /// transaction (dropped from the pool, or a conversion whose pricing
    /// record expired), its key images are released and its history entry
    /// becomes `failed`, instead of the funds staying locked until a full
    /// rescan. A transaction still in the pool, or a daemon that cannot be
    /// asked, keeps the spend pending.
    fn expire_pending_spends(&mut self) {
        let stale = self.tracker().stale_pending_txids(self.height());
        if stale.is_empty() {
            return;
        }
        let txids: Vec<String> = stale.iter().map(|txid| to_hex(&txid.0)).collect();
        let Ok(known) = self.daemon.get_transactions(&txids) else {
            return;
        };
        let alive: HashSet<String> = known
            .iter()
            .filter(|tx| tx.in_pool || tx.block_height > 0)
            .map(|tx| tx.tx_hash.clone())
            .collect();
        let mut changed = false;
        for (txid, hex) in stale.iter().zip(&txids) {
            if !alive.contains(hex) {
                changed |= self.store.tracker_mut().fail_pending_transaction(txid) > 0;
            }
        }
        if changed {
            self.persist_best_effort();
        }
    }

    /// Persist after a state change that must survive a crash; a failure is
    /// reported but does not undo the change already made in memory.
    fn persist_best_effort(&mut self) {
        if let Err(error) = self.store() {
            eprintln!("failed to store wallet: {}", error.message);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn process_blocks(
        &mut self,
        response: &BlocksResponse,
        received: &mut bool,
    ) -> Result<u64, ServiceError> {
        let decode = |reason: &str| {
            ServiceError::new(codes::UNKNOWN_ERROR, format!("daemon returned {reason}"))
        };
        let mut processed = 0;
        for (offset, entry) in response.blocks.iter().enumerate() {
            let height = response.start_height + offset as u64;
            let block = Block::from_bytes(&entry.block).map_err(|_| decode("an invalid block"))?;
            let id = to_hex(&block.id());
            match self.state.block_ids.get(height as usize) {
                Some(known) if *known == id => continue,
                Some(_) => {
                    check_reorg(offset, height, self.state.block_ids.len() as u64)?;
                    // Reorg: detach everything from `height`.
                    let keep = height.saturating_sub(1);
                    let tracker = self.store.tracker_mut();
                    if keep < tracker.tip_height() {
                        tracker
                            .pop_blocks(keep)
                            .map_err(|error| wallet_error(&error))?;
                    }
                    self.state.block_ids.truncate(height as usize);
                }
                None if height as usize != self.state.block_ids.len() => {
                    return Err(decode("a non-contiguous block range"));
                }
                None => {}
            }
            // The block must extend the chain the wallet holds. Together with
            // the id check above this binds every block to its parent.
            if height > 0 {
                let parent = self.state.block_ids.get(height as usize - 1);
                if parent != Some(&to_hex(&block.header.prev_id)) {
                    return Err(decode("a block that does not link to its parent"));
                }
            }
            if entry.txs.len() != block.tx_hashes.len() {
                return Err(decode("a block with missing transactions"));
            }
            let mut transactions = Vec::with_capacity(entry.txs.len() + 1);
            transactions.push(block.miner_tx.clone());
            for (blob, expected) in entry.txs.iter().zip(&block.tx_hashes) {
                let tx =
                    Transaction::from_bytes(blob).map_err(|_| decode("an invalid transaction"))?;
                // The block id commits to `tx_hashes`, not to the blobs: a
                // daemon (or anyone on the plaintext link) could otherwise
                // pair a genuine block with substituted transactions.
                if tx.hash() != *expected {
                    return Err(decode("a transaction that does not match the block"));
                }
                transactions.push(tx);
            }
            // wallet2 refuses responses whose output index lists do not match
            // the transactions; defaulting a missing index to zero would
            // record outputs that can never be spent.
            let (Some(global), Some(per_asset)) = (
                response.output_indices.get(offset),
                response.asset_type_output_indices.get(offset),
            ) else {
                return Err(decode("a block without output indices"));
            };
            if global.indices.len() != transactions.len()
                || per_asset.indices.len() != transactions.len()
            {
                return Err(decode(
                    "output indices for the wrong number of transactions",
                ));
            }
            for (tx_index, tx) in transactions.iter().enumerate() {
                let global_indices = global.indices[tx_index].indices.as_slice();
                let asset_indices = per_asset.indices[tx_index].indices.as_slice();
                if global_indices.len() != tx.prefix.vout.len()
                    || asset_indices.len() != tx.prefix.vout.len()
                {
                    return Err(decode("output indices that do not match the outputs"));
                }
                self.process_transaction(
                    tx,
                    height,
                    block.header.timestamp,
                    global_indices,
                    asset_indices,
                    received,
                );
            }
            let reward = zph_coinbase_reward(&block.miner_tx);
            if reward > 0 {
                self.state.last_block_reward = reward;
            }
            self.state.block_ids.push(id);
            processed += 1;
        }
        Ok(processed)
    }

    /// Apply one transaction of a block. Nothing here can fail the refresh:
    /// a transaction the wallet cannot parse, whose public key is missing or
    /// not a point, or that spends one key image twice pays this wallet
    /// nothing (`wallet2` logs and skips it), and the next block still
    /// syncs. Spent key images are always applied when they are valid.
    #[allow(clippy::too_many_lines)]
    fn process_transaction(
        &mut self,
        tx: &Transaction,
        height: u64,
        timestamp: u64,
        global_indices: &[u64],
        asset_indices: &[u64],
        received: &mut bool,
    ) {
        let txid = Hash(tx.hash());
        let Some(key_images) = transaction_key_images(tx) else {
            return;
        };
        let fee = if tx.is_coinbase() {
            0
        } else {
            tx.rct().map(|rct| rct.base.fee).unwrap_or(0)
        };
        // Outgoing: key images of our outputs.
        let mut spent_total = 0_u64;
        let mut spent_asset = None;
        let mut spent_subaddresses = Vec::new();
        for image in key_images {
            let Some(output) = self
                .tracker()
                .outputs()
                .find(|output| output.key_image == Some(image))
            else {
                continue;
            };
            spent_total = spent_total.saturating_add(output.amount);
            spent_asset = Some(output.asset);
            let index = output.subaddress.unwrap_or((0, 0));
            if !spent_subaddresses.contains(&index) {
                spent_subaddresses.push(index);
            }
            // Only our own key images are tracked; a pending spend recorded
            // at submission is moved to its confirmation height.
            self.store
                .tracker_mut()
                .confirm_spent_key_image(image, height);
        }
        // Incoming.
        let candidate = ScannableTransaction::from_transaction(tx).ok();
        let owned = candidate
            .as_ref()
            .and_then(|candidate| self.scanner.scan_transaction(candidate, height).ok())
            .unwrap_or_default();
        let mut incoming: IncomingTotals = BTreeMap::new();
        for mut output in owned {
            let index = output.output_index as usize;
            let (Some(global), Some(asset_specific)) =
                (global_indices.get(index), asset_indices.get(index))
            else {
                continue;
            };
            output.set_output_indices(*global, *asset_specific);
            let subaddress = output.subaddress.unwrap_or((0, 0));
            let (asset, amount) = (output.asset, output.amount);
            if self.store.tracker_mut().insert(output) == zephyr_wallet::InsertOutcome::Ignored {
                // A rescan of a known output, or a duplicate one-time key
                // (burning bug) that must not be credited twice.
                continue;
            }
            self.expand_subaddresses(subaddress);
            let entry = incoming.entry((asset, subaddress)).or_default();
            entry.0 = entry.0.saturating_add(amount);
            entry.1.push(amount);
            *received = true;
        }
        let payment_id = candidate.as_ref().map_or_else(
            || "0000000000000000".to_owned(),
            |candidate| {
                if spent_total > 0 {
                    // An outgoing nonce is encrypted for the recipient; the
                    // sender's view key would decrypt it to garbage.
                    "0000000000000000".to_owned()
                } else {
                    decrypt_payment_id(tx, &self.keys.view_secret, &candidate.tx_public_key)
                }
            },
        );
        // Change is what comes back to an account that paid; outputs to
        // another account of this wallet are a real incoming transfer.
        let spent_majors: Vec<u32> = spent_subaddresses.iter().map(|index| index.0).collect();
        let is_change = |asset: Asset, subaddress: (u32, u32)| {
            spent_total > 0 && Some(asset) == spent_asset && spent_majors.contains(&subaddress.0)
        };
        let change_back: u64 = incoming
            .iter()
            .filter(|((asset, subaddress), _)| is_change(*asset, *subaddress))
            .map(|(_, (amount, _))| *amount)
            .fold(0_u64, u64::saturating_add);
        if spent_total > 0 {
            let asset = spent_asset.unwrap_or(Asset::Zph);
            let pending = self
                .tracker()
                .transfers()
                .iter()
                .find(|record| record.txid == txid && record.kind == TransferKind::Pending)
                .cloned();
            let mut record = pending.unwrap_or_else(|| TransferRecord {
                txid,
                payment_id: payment_id.clone(),
                asset,
                height,
                timestamp,
                amount: spent_total.saturating_sub(change_back).saturating_sub(fee),
                amounts: Vec::new(),
                fee,
                note: String::new(),
                destinations: Vec::new(),
                kind: TransferKind::Out,
                unlock_time: tx.prefix.unlock_time,
                locked: false,
                subaddr_index: spent_subaddresses[0],
                subaddr_indices: spent_subaddresses.clone(),
                address: String::new(),
                double_spend_seen: false,
            });
            // Replace the pending entry with the confirmed one.
            let tracker = self.store.tracker_mut();
            tracker_remove(tracker, &txid, TransferKind::Pending);
            record.kind = TransferKind::Out;
            record.height = height;
            record.timestamp = timestamp;
            tracker.record_transfer(record);
        }
        for ((asset, subaddress), (amount, amounts)) in incoming {
            if is_change(asset, subaddress) {
                continue;
            }
            let address = self.address(subaddress.0, subaddress.1).encode();
            self.store.tracker_mut().record_transfer(TransferRecord {
                txid,
                payment_id: payment_id.clone(),
                asset,
                height,
                timestamp,
                amount,
                amounts,
                fee,
                note: String::new(),
                destinations: Vec::new(),
                kind: if tx.is_coinbase() {
                    TransferKind::Block
                } else {
                    TransferKind::In
                },
                unlock_time: tx.prefix.unlock_time,
                locked: true,
                subaddr_index: subaddress,
                subaddr_indices: vec![subaddress],
                address,
                double_spend_seen: false,
            });
        }
    }

    fn expand_subaddresses(&mut self, (major, minor): (u32, u32)) {
        let before = self.lookahead_snapshot();
        let mut changed = false;
        while self.state.accounts.len() <= major as usize {
            self.state.accounts.push(vec![String::new()]);
            self.state.account_tags.push(String::new());
            changed = true;
        }
        let labels = &mut self.state.accounts[major as usize];
        while labels.len() <= minor as usize {
            labels.push(String::new());
            changed = true;
        }
        if changed {
            self.extend_lookahead(&before);
        }
    }

    /// Balance per subaddress of `account` for `asset`.
    #[must_use]
    pub fn balance_per_subaddress(
        &self,
        asset: Asset,
        account: u32,
    ) -> BTreeMap<u32, SubaddressBalance> {
        let height = self.height();
        let mut map: BTreeMap<u32, SubaddressBalance> = BTreeMap::new();
        for output in self.tracker().unspent_outputs() {
            let (major, minor) = output.subaddress.unwrap_or((0, 0));
            if output.asset != asset || major != account {
                continue;
            }
            let entry = map.entry(minor).or_default();
            entry.balance = entry.balance.saturating_add(output.amount);
            entry.outputs += 1;
            if BalanceTracker::output_unlocked(output, height, self.state.adjusted_time) {
                entry.unlocked = entry.unlocked.saturating_add(output.amount);
            } else {
                let (blocks, seconds) = time_to_unlock(output, height, self.state.adjusted_time);
                entry.blocks_to_unlock = entry.blocks_to_unlock.max(blocks);
                entry.time_to_unlock = entry.time_to_unlock.max(seconds);
            }
        }
        map
    }

    /// History entries filtered by account.
    #[must_use]
    pub fn history(&self, account: Option<u32>) -> Vec<HistoryEntry> {
        let height = self.height();
        let reward = self.state.last_block_reward;
        self.tracker()
            .transfers()
            .iter()
            .filter(|record| account.is_none_or(|account| record.subaddr_index.0 == account))
            .map(|record| {
                let confirmations = if record.height > 0 && height > record.height {
                    height - record.height
                } else {
                    0
                };
                let locked = match record.kind {
                    TransferKind::In | TransferKind::Block => {
                        let probe = OwnedOutput {
                            tx_hash: record.txid,
                            output_index: 0,
                            asset: record.asset,
                            amount: record.amount,
                            public_key: PublicKey::default(),
                            derivation: zephyr_crypto::KeyDerivation::default(),
                            subaddress: None,
                            height: record.height,
                            key_image: None,
                            coinbase: record.kind == TransferKind::Block,
                            unlock_time: record.unlock_time,
                            global_output_index: 0,
                            asset_output_index: 0,
                            mask: SecretKey::default(),
                        };
                        !BalanceTracker::output_unlocked(&probe, height, self.state.adjusted_time)
                    }
                    _ => false,
                };
                HistoryEntry {
                    suggested_confirmations_threshold: if reward == 0 {
                        0
                    } else {
                        record.amount.div_ceil(reward)
                    },
                    confirmations,
                    locked,
                    record: record.clone(),
                }
            })
            .collect()
    }

    /// Stored transaction keys.
    pub fn tx_keys(&self, txid: &Hash) -> Result<Vec<SecretKey>, ServiceError> {
        self.tracker()
            .tx_keys(txid)
            .map(<[SecretKey]>::to_vec)
            .ok_or_else(|| {
                ServiceError::new(codes::NO_TXKEY, "No tx secret key is stored for this tx")
            })
    }

    /// `check_tx_key` against the daemon copy of `txid`.
    pub fn check_tx_key(
        &self,
        txid: &str,
        tx_key: &SecretKey,
        additional: &[SecretKey],
        address: &Address,
    ) -> Result<(BTreeMap<String, u64>, bool, u64), ServiceError> {
        let txs = self.daemon.get_transactions(&[txid.to_owned()])?;
        let found = txs.first().ok_or_else(|| {
            ServiceError::new(
                codes::UNKNOWN_ERROR,
                "Failed to get transaction from daemon",
            )
        })?;
        let blob = from_hex(&found.as_hex).map_err(|_| {
            ServiceError::new(
                codes::UNKNOWN_ERROR,
                "Failed to parse transaction from daemon",
            )
        })?;
        let tx = Transaction::from_bytes(&blob).map_err(|_| {
            ServiceError::new(
                codes::UNKNOWN_ERROR,
                "Failed to validate transaction from daemon",
            )
        })?;
        if to_hex(&tx.hash()) != txid {
            return Err(ServiceError::new(
                codes::UNKNOWN_ERROR,
                "Failed to get the right transaction from daemon",
            ));
        }
        let received = zephyr_wallet::check_tx_key(&tx, tx_key, additional, address)
            .map_err(|error| wallet_error(&error))?;
        let confirmations = if found.in_pool {
            0
        } else {
            let height = self.daemon.get_info()?.height;
            height.saturating_sub(found.block_height)
        };
        Ok((received, found.in_pool, confirmations))
    }

    #[allow(clippy::too_many_arguments)]
    fn transfer_request(
        &self,
        source: Asset,
        destination: Asset,
        destinations: Vec<Destination>,
        account: u32,
        subaddr_indices: Vec<u32>,
        priority: u32,
        unlock_time: u64,
    ) -> Result<TransferRequest, ServiceError> {
        if account >= self.account_count() {
            return Err(ServiceError::new(
                codes::ACCOUNT_INDEX_OUT_OF_BOUNDS,
                "account index is out of bound",
            ));
        }
        let fees = self.daemon.fee_estimate()?;
        let base_fee = fees.base_fee(priority);
        if base_fee > self.max_fee_per_byte
            || fees.quantization_mask == 0
            || fees.quantization_mask > MAX_FEE_QUANTIZATION_MASK
        {
            return Err(ServiceError::new(
                codes::GENERIC_TRANSFER_ERROR,
                format!(
                    "daemon fee estimate exceeds the safety ceiling: {base_fee} per byte \
                     (max {}), quantization mask {} (max {MAX_FEE_QUANTIZATION_MASK})",
                    self.max_fee_per_byte, fees.quantization_mask
                ),
            ));
        }
        let hf_version = self.daemon.hard_fork_version()?;
        let conversion = if source == destination {
            None
        } else {
            let pricing_record_height = self.height().saturating_sub(1);
            let (pricing_record, record_hf) = self.daemon.pricing_record(pricing_record_height)?;
            // `Z4`: never compute a conversion from rates the oracle did not
            // sign. The record is checked with the hard fork of its block,
            // the history with every Djed era version up to the newest one.
            verify_pricing_record(&pricing_record, record_hf, &self.oracle_public_key)
                .map_err(|error| untrusted_pricing(&error))?;
            let history = self.daemon.pricing_record_history()?;
            verify_pricing_history(&history, hf_version.max(record_hf), &self.oracle_public_key)
                .map_err(|error| untrusted_pricing(&error))?;
            let pairs = self.daemon.circulating_supply()?;
            let refs: Vec<(&str, u64)> = pairs
                .iter()
                .map(|(label, amount)| (label.as_str(), *amount))
                .collect();
            Some(ConversionContext {
                pricing_record,
                pricing_record_height,
                supply: Some(CirculatingSupply::from_pairs(&refs)),
                history,
            })
        };
        Ok(TransferRequest {
            source_asset: source,
            destination_asset: destination,
            destinations,
            account,
            subaddr_indices,
            fee: FeeParams {
                base_fee,
                quantization_mask: fees.quantization_mask,
            },
            unlock_time,
            ring_size: DEFAULT_RING_SIZE,
            blockchain_height: self.height(),
            adjusted_time: self.state.adjusted_time,
            hf_version,
            conversion,
        })
    }

    /// `transfer` / `transfer_split`.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer(
        &mut self,
        source: Asset,
        destination: Asset,
        destinations: Vec<Destination>,
        account: u32,
        subaddr_indices: Vec<u32>,
        priority: u32,
        unlock_time: u64,
        split: bool,
        do_not_relay: bool,
    ) -> Result<Vec<BuiltTransaction>, ServiceError> {
        let request = self.transfer_request(
            source,
            destination,
            destinations,
            account,
            subaddr_indices,
            priority,
            unlock_time,
        )?;
        let builder = TxBuilder::new(&self.scanner, self.store.tracker())
            .map_err(|error| transfer_error(&error))?;
        let mut source_outputs = DaemonOutputs(self.daemon.as_ref());
        let built = if split {
            builder.transfer_split(&request, &mut source_outputs)
        } else {
            builder
                .transfer(&request, &mut source_outputs)
                .map(|tx| vec![tx])
        }
        .map_err(|error| transfer_error(&error))?;
        self.commit(&built, do_not_relay)?;
        Ok(built)
    }

    /// `sweep_all`.
    #[allow(clippy::too_many_arguments)]
    pub fn sweep_all(
        &mut self,
        asset: Asset,
        address: Address,
        account: u32,
        subaddr_indices: Vec<u32>,
        priority: u32,
        outputs: usize,
        below_amount: u64,
        unlock_time: u64,
        do_not_relay: bool,
    ) -> Result<Vec<BuiltTransaction>, ServiceError> {
        let request = self.transfer_request(
            asset,
            asset,
            Vec::new(),
            account,
            subaddr_indices,
            priority,
            unlock_time,
        )?;
        let builder = TxBuilder::new(&self.scanner, self.store.tracker())
            .map_err(|error| transfer_error(&error))?;
        let mut source_outputs = DaemonOutputs(self.daemon.as_ref());
        let built = builder
            .sweep_all(
                &request,
                &mut source_outputs,
                address,
                outputs,
                below_amount,
            )
            .map_err(|error| transfer_error(&error))?;
        self.commit(&built, do_not_relay)?;
        Ok(built)
    }

    /// Relay (unless `do_not_relay`) and record pending history and keys.
    ///
    /// Every transaction secret key is written to disk before anything is
    /// relayed, so `get_tx_key` proofs survive a crash, a `SIGTERM`, or a
    /// failure relaying a later transaction of the same batch. Relayed
    /// transactions and their pending spends are persisted afterwards.
    fn commit(
        &mut self,
        built: &[BuiltTransaction],
        do_not_relay: bool,
    ) -> Result<(), ServiceError> {
        for tx in built {
            self.store
                .tracker_mut()
                .record_tx_keys(tx.tx_hash, tx.all_tx_keys());
        }
        self.store()?;
        let mut outcome = Ok(());
        for tx in built {
            if do_not_relay {
                continue;
            }
            let relayed = self
                .daemon
                .send_raw_transaction(&to_hex(&tx.blob()), false)
                .map_err(ServiceError::from)
                .and_then(|response| {
                    if response.not_relayed {
                        Err(ServiceError::new(
                            codes::GENERIC_TRANSFER_ERROR,
                            "transaction was not relayed",
                        ))
                    } else {
                        Ok(())
                    }
                });
            if let Err(error) = relayed {
                // Earlier transactions of the batch are already out: keep
                // their pending state and report the failure.
                outcome = Err(error);
                break;
            }
            self.record_pending(tx);
        }
        if !do_not_relay {
            self.persist_best_effort();
        }
        outcome
    }

    /// Mark a relayed transaction's inputs as pending spends and record its
    /// pending history entry.
    fn record_pending(&mut self, tx: &BuiltTransaction) {
        let height = self.height();
        let first_image = tx.spent_key_images.first().copied();
        let account = self
            .tracker()
            .outputs()
            .find(|output| output.key_image.is_some() && output.key_image == first_image)
            .and_then(|output| output.subaddress)
            .unwrap_or((0, 0));
        let payment_id = tx
            .destinations
            .iter()
            .find_map(|(address, _)| Address::decode(address).ok()?.payment_id)
            .map_or_else(|| "0000000000000000".to_owned(), |id| to_hex(&id));
        let tracker = self.store.tracker_mut();
        for image in &tx.spent_key_images {
            tracker.record_pending_spend(*image, tx.tx_hash, height);
        }
        {
            tracker.record_transfer(TransferRecord {
                txid: tx.tx_hash,
                payment_id,
                asset: tx.source_asset,
                height: 0,
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_secs()),
                amount: tx.amount,
                amounts: tx.amounts_by_dest.clone(),
                fee: tx.fee,
                note: String::new(),
                destinations: tx
                    .destinations
                    .iter()
                    .map(|(address, amount)| zephyr_wallet::TransferDestination {
                        amount: *amount,
                        address: address.clone(),
                    })
                    .collect(),
                kind: TransferKind::Pending,
                unlock_time: tx.tx.prefix.unlock_time,
                locked: false,
                subaddr_index: (account.0, 0),
                subaddr_indices: vec![account],
                address: String::new(),
                double_spend_seen: false,
            });
        }
    }
}

/// `ORPHANED_BLOCKS_MAX_COUNT`, the default `wallet2::m_max_reorg_depth`.
pub const MAX_REORG_DEPTH: u64 = 100;

/// The two checks `wallet2::process_parsed_blocks` applies before it detaches
/// blocks for a reorganisation reported by the daemon:
///
/// * a split may not start at the first block of a `get_blocks` response,
///   which an honest daemon always anchors on a block the wallet knows;
/// * the reorg depth may not exceed [`MAX_REORG_DEPTH`], so a hostile or
///   broken daemon cannot unwind an arbitrary amount of wallet history.
fn check_reorg(offset: usize, height: u64, known_blocks: u64) -> Result<(), ServiceError> {
    if offset == 0 {
        return Err(ServiceError::new(
            codes::UNKNOWN_ERROR,
            format!(
                "wrong daemon response: split starts from the first block in response \
                 (height {height})"
            ),
        ));
    }
    let depth = known_blocks.saturating_sub(height);
    if depth > MAX_REORG_DEPTH {
        return Err(ServiceError::new(
            codes::UNKNOWN_ERROR,
            format!("reorg exceeds maximum allowed depth, reorg depth: {depth}"),
        ));
    }
    Ok(())
}

/// ZPH paid by a coinbase, used for the `get_transfers` block reward hint.
///
/// The amounts come from the daemon, so the total saturates instead of
/// overflowing (an overflow would panic a debug build of the wallet).
fn zph_coinbase_reward(miner_tx: &Transaction) -> u64 {
    miner_tx
        .prefix
        .vout
        .iter()
        .filter(|output| {
            output.target.asset_type().is_some_and(|asset| {
                zephyr_primitives::types::decode_asset(asset) == Some(Asset::Zph)
            })
        })
        .map(|output| output.amount)
        .fold(0_u64, u64::saturating_add)
}

fn tracker_remove(tracker: &mut BalanceTracker, txid: &Hash, kind: TransferKind) {
    tracker.remove_transfer(txid, kind);
}

/// Blocks and seconds until an output unlocks.
fn time_to_unlock(output: &OwnedOutput, height: u64, adjusted_time: u64) -> (u64, u64) {
    let age_unlock = output
        .height
        .saturating_add(zephyr_wallet::NORMAL_UNLOCK_BLOCKS);
    let mut blocks = age_unlock.saturating_sub(height);
    let mut seconds = 0;
    if output.unlock_time < zephyr_wallet::CRYPTONOTE_MAX_BLOCK_NUMBER {
        blocks = blocks.max(output.unlock_time.saturating_sub(height));
    } else {
        seconds = output.unlock_time.saturating_sub(adjusted_time);
    }
    (blocks, seconds)
}

/// Decrypt a short payment id addressed to this wallet; zeros otherwise.
///
/// Fields are walked like `parse_tx_extra`: varint lengths (a nonce of 128
/// bytes or more has a two byte length), every known tag, and a stop at the
/// first field that does not parse.
fn decrypt_payment_id(tx: &Transaction, view_secret: &SecretKey, tx_public: &PublicKey) -> String {
    let mut reader = Reader::new(&tx.prefix.extra);
    while reader.remaining() > 0 {
        let Ok(tag) = reader.read_u8() else {
            break;
        };
        let parsed = match tag {
            0x00 => break,
            0x01 => reader.read_array::<32>().map(|_| None),
            0x02 => reader.read_var_bytes().map(|nonce| Some(nonce.to_vec())),
            0x03 | 0xde => reader.read_var_bytes().map(|_| None),
            0x04 => (|| {
                let count = reader.read_varint()?;
                for _ in 0..count {
                    reader.read_array::<32>()?;
                }
                Ok(None)
            })(),
            _ => break,
        };
        let Ok(field) = parsed else {
            break;
        };
        let Some(nonce) = field else {
            continue;
        };
        if nonce.len() == 9 && nonce[0] == 0x01 {
            let mut id = [0_u8; 8];
            id.copy_from_slice(&nonce[1..]);
            if let Ok(plain) = encrypt_payment_id(id, tx_public, view_secret) {
                return to_hex(&plain);
            }
        }
        if nonce.len() == 33 && nonce[0] == 0x00 {
            return to_hex(&nonce[1..]);
        }
    }
    "0000000000000000".to_owned()
}

/// Derive the spend public key for imported keys.
#[must_use]
pub fn keys_from_secrets(
    network: Network,
    spend_secret: SecretKey,
    view_secret: SecretKey,
) -> WalletKeys {
    WalletKeys {
        network,
        spend_public: public_key_from_secret(&spend_secret),
        spend_secret: Some(spend_secret),
        view_secret,
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use zephyr_primitives::types::{TransactionPrefix, TxIn, TxOut, TxOutTarget};

    fn coinbase(outputs: &[(&str, u64)]) -> Transaction {
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: 60,
                vin: vec![TxIn::Gen { height: 0 }],
                vout: outputs
                    .iter()
                    .map(|(asset, amount)| TxOut {
                        amount: *amount,
                        target: TxOutTarget::TaggedKey {
                            key: [1_u8; 32],
                            asset_type: asset.as_bytes().to_vec(),
                            view_tag: 0,
                        },
                    })
                    .collect(),
                extra: Vec::new(),
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: vec![0],
            rct_prunable: Vec::new(),
        }
    }

    /// Ground truth `SB-009` (`wallet2::refresh`): reorgs are bounded by the
    /// C++ `max_reorg_depth` default and may not start at the response anchor.
    #[test]
    fn reorgs_follow_wallet2_depth_and_anchor_rules() {
        assert!(check_reorg(1, 950, 1_000).is_ok());
        assert!(check_reorg(5, 900, 1_000).is_ok());
        assert!(check_reorg(5, 899, 1_000).is_err());
        assert!(check_reorg(5, 0, 1_000).is_err());
        assert!(check_reorg(0, 999, 1_000).is_err());
    }

    /// `ZEPH-RS-19`: extra lengths are varints. A nonce of 128 bytes or
    /// more (two byte length) and a merge mining tag before the payment id
    /// nonce used to derail the parser.
    #[test]
    fn zeph_rs_19_payment_id_parser_reads_varint_lengths() {
        let view_secret = SecretKey([5; 32]);
        let tx_secret = SecretKey([6; 32]);
        let tx_public = public_key_from_secret(&tx_secret);
        let view_public = public_key_from_secret(&view_secret);
        let encrypted = encrypt_payment_id(*b"pay-id-1", &view_public, &tx_secret).unwrap();
        let mut extra = vec![0x01];
        extra.extend_from_slice(&tx_public.0);
        extra.extend_from_slice(&[0x02, 0xc8, 0x01]); // 200 byte nonce
        extra.extend_from_slice(&[0x00; 200]);
        extra.extend_from_slice(&[0x03, 33, 0x01]);
        extra.extend_from_slice(&[0xee; 32]);
        extra.extend_from_slice(&[0x02, 9, 0x01]);
        extra.extend_from_slice(&encrypted);
        let mut tx = coinbase(&[]);
        tx.prefix.extra = extra;
        assert_eq!(
            decrypt_payment_id(&tx, &view_secret, &tx_public),
            to_hex(b"pay-id-1")
        );
    }

    /// A hostile daemon can serve a coinbase whose outputs sum past
    /// `u64::MAX`; the wallet must not panic while refreshing.
    #[test]
    fn coinbase_reward_from_a_hostile_daemon_saturates() {
        let tx = coinbase(&[("ZPH", u64::MAX), ("ZPH", u64::MAX), ("ZSD", 5)]);
        assert_eq!(zph_coinbase_reward(&tx), u64::MAX);
        let tx = coinbase(&[("ZPH", 7), ("ZSD", 9), ("ZEPH", 5)]);
        assert_eq!(zph_coinbase_reward(&tx), 12);
    }
}
