//! JSON-RPC 2.0 front end matching `wallet_rpc_server.cpp` and the schemas in
//! `wallet_rpc_server_commands_defs.h`.
//!
//! Responses reproduce epee's JSON shape: empty containers are omitted
//! (`serialize_stl_container_t_*` returns early) and `KV_SERIALIZE_OPT`
//! fields equal to their default are skipped on store. Request fields are
//! optional, as epee fills missing values with defaults.

use std::collections::BTreeSet;
use std::sync::Mutex;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use zephyr_crypto::{from_hex, to_hex, Address, AddressKind, Hash, SecretKey};
use zephyr_http::digest::{AuthOutcome, DigestAuth};
use zephyr_http::{HttpRequest, HttpResponse};
use zephyr_primitives::Asset;
use zephyr_wallet::{BuiltTransaction, Destination, TransferKind};

use crate::wallet::{codes, HistoryEntry, ServiceError, WalletService};

/// `WALLET_RPC_VERSION_MAJOR`.
pub const WALLET_RPC_VERSION_MAJOR: u32 = 1;
/// `WALLET_RPC_VERSION_MINOR`.
pub const WALLET_RPC_VERSION_MINOR: u32 = 27;
/// `MAKE_WALLET_RPC_VERSION(major, minor)`.
pub const WALLET_RPC_VERSION: u32 = (WALLET_RPC_VERSION_MAJOR << 16) | WALLET_RPC_VERSION_MINOR;
/// `CRYPTONOTE_MAX_BLOCK_NUMBER`, the default `max_height` for `get_transfers`.
const CRYPTONOTE_MAX_BLOCK_NUMBER: u64 = 500_000_000;
/// JSON-RPC "Method not found".
const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC "Parse error".
const PARSE_ERROR: i64 = -32700;

/// Shared server state.
pub struct RpcState {
    /// The open wallet. `None` answers `NOT_OPEN`.
    pub wallet: Mutex<Option<WalletService>>,
    /// Digest authentication, unless `--disable-rpc-login`.
    pub auth: Option<DigestAuth>,
    /// Without authentication, only accept requests whose `Host` (and
    /// `Origin`, when present) name a loopback address. Set when the server
    /// is bound to loopback; it blocks DNS rebinding from a browser.
    pub loopback_only: bool,
}

/// Methods `--restricted-rpc` denies with `WALLET_RPC_ERROR_CODE_DENIED`.
///
/// The C++ server denies `transfer`, `transfer_split`, `sweep_all`, `store`,
/// `query_key`, `refresh`, `get_transfers`, and `get_transfer_by_txid` among
/// the methods served here. `get_tx_key` (transaction secret export) and
/// `create_address` (state change, and costly with a large `count`) are
/// denied as well: a restricted endpoint is meant to be safe to expose.
pub const RESTRICTED_METHODS: &[&str] = &[
    "transfer",
    "transfer_split",
    "sweep_all",
    "query_key",
    "get_tx_key",
    "create_address",
    "store",
    "refresh",
    "get_transfers",
    "get_transfer_by_txid",
];

/// True when `host` (a `Host` header value or an origin's authority) names
/// a loopback address, with or without a port.
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((name, port))
                if port.is_empty()
                    || port
                        .strip_prefix(':')
                        .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())) =>
            {
                name
            }
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') => {
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                name
            }
            Some(_) => return false,
            None => host,
        }
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Browser-request defenses for an unauthenticated server: a simple
/// cross-origin `POST` (`text/plain`, form encodings) is refused because the
/// body must be declared JSON, and a `Host` or `Origin` that is not loopback
/// (DNS rebinding, a foreign page) is refused.
fn csrf_rejection(state: &RpcState, request: &HttpRequest) -> Option<HttpResponse> {
    let json = request.header("content-type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    });
    if !json {
        return Some(HttpResponse::text(
            415,
            "Content-Type must be application/json",
        ));
    }
    if state.loopback_only {
        if !request.header("host").is_some_and(is_loopback_host) {
            return Some(HttpResponse::text(403, "Forbidden"));
        }
        if let Some(origin) = request.header("origin") {
            let authority = origin
                .split_once("://")
                .map_or(origin, |(_, rest)| rest)
                .trim_end_matches('/');
            if !is_loopback_host(authority) {
                return Some(HttpResponse::text(403, "Forbidden"));
            }
        }
    }
    None
}

/// Remove every empty array, recursively, as epee never emits them.
#[must_use]
pub fn epee_json(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, value)| !matches!(value, Value::Array(items) if items.is_empty()))
                .map(|(key, value)| (key, epee_json(value)))
                .collect::<Map<String, Value>>(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(epee_json).collect()),
        other => other,
    }
}

/// HTTP entry point: authentication, routing, JSON-RPC framing.
pub fn handle(state: &RpcState, request: &HttpRequest) -> HttpResponse {
    if let Some(auth) = &state.auth {
        match auth.verify(
            &request.method,
            &request.target,
            request.header("authorization"),
        ) {
            AuthOutcome::Authorized => {}
            AuthOutcome::Challenge { stale } => {
                let mut response = HttpResponse::text(401, "Unauthorized");
                for (name, value) in auth.challenge(stale) {
                    response = response.with_header(&name, value);
                }
                return response;
            }
        }
    }
    if request.path != "/json_rpc" {
        return HttpResponse::text(404, "Not Found");
    }
    if request.method != "POST" {
        return HttpResponse::text(405, "Method Not Allowed");
    }
    if state.auth.is_none() {
        if let Some(rejection) = csrf_rejection(state, request) {
            return rejection;
        }
    }
    HttpResponse::json(
        200,
        handle_json_rpc(state, &request.body)
            .to_string()
            .into_bytes(),
    )
}

/// Parse and dispatch one JSON-RPC body.
pub fn handle_json_rpc(state: &RpcState, body: &[u8]) -> Value {
    let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
        return error_envelope(&Value::from(0), PARSE_ERROR, "Parse error");
    };
    let id = parsed.get("id").cloned().unwrap_or(Value::from(0));
    let Some(method) = parsed.get("method").and_then(Value::as_str) else {
        return error_envelope(&id, PARSE_ERROR, "Parse error");
    };
    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));
    let Ok(mut guard) = state.wallet.lock() else {
        return error_envelope(&id, codes::UNKNOWN_ERROR, "wallet lock poisoned");
    };
    let result = match guard.as_mut() {
        Some(wallet) => dispatch(wallet, method, &params),
        None if is_known(method) => Err(ServiceError::new(codes::NOT_OPEN, "No wallet file")),
        None => Err(ServiceError::new(METHOD_NOT_FOUND, "Method not found")),
    };
    match result {
        Ok(result) => json!({"id": id, "jsonrpc": "2.0", "result": epee_json(result)}),
        Err(error) => error_envelope(&id, error.code, &error.message),
    }
}

fn error_envelope(id: &Value, code: i64, message: &str) -> Value {
    json!({"error": {"code": code, "message": message}, "id": id, "jsonrpc": "2.0"})
}

const METHODS: &[&str] = &[
    "get_version",
    "get_height",
    "getheight",
    "get_address",
    "getaddress",
    "create_address",
    "get_balance",
    "getbalance",
    "get_accounts",
    "transfer",
    "transfer_split",
    "sweep_all",
    "get_transfers",
    "get_transfer_by_txid",
    "get_tx_key",
    "check_tx_key",
    "refresh",
    "store",
    "query_key",
];

fn is_known(method: &str) -> bool {
    METHODS.contains(&method)
}

fn params<T: for<'de> Deserialize<'de> + Default>(value: &Value) -> Result<T, ServiceError> {
    if value.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(value.clone())
        .map_err(|error| ServiceError::new(PARSE_ERROR, format!("Invalid params: {error}")))
}

/// Route one method.
pub fn dispatch(
    wallet: &mut WalletService,
    method: &str,
    value: &Value,
) -> Result<Value, ServiceError> {
    if wallet.is_restricted() && RESTRICTED_METHODS.contains(&method) {
        return Err(ServiceError::new(
            codes::DENIED,
            "Command unavailable in restricted mode.",
        ));
    }
    match method {
        "get_version" => Ok(json!({"version": WALLET_RPC_VERSION, "release": true})),
        "get_height" | "getheight" => Ok(json!({"height": wallet.height()})),
        "get_address" | "getaddress" => get_address(wallet, &params(value)?),
        "create_address" => create_address(wallet, &params(value)?),
        "get_balance" | "getbalance" => get_balance(wallet, &params(value)?),
        "get_accounts" => get_accounts(wallet, &params(value)?),
        "transfer" => transfer(wallet, params(value)?, false),
        "transfer_split" => transfer(wallet, params(value)?, true),
        "sweep_all" => sweep_all(wallet, &params(value)?),
        "get_transfers" => get_transfers(wallet, &params(value)?),
        "get_transfer_by_txid" => get_transfer_by_txid(wallet, &params(value)?),
        "get_tx_key" => get_tx_key(wallet, &params(value)?),
        "check_tx_key" => check_tx_key(wallet, &params(value)?),
        "refresh" => {
            let request: RefreshRequest = params(value)?;
            let (blocks_fetched, received_money) = wallet.refresh(request.start_height)?;
            Ok(json!({"blocks_fetched": blocks_fetched, "received_money": received_money}))
        }
        "store" => {
            wallet.store()?;
            Ok(json!({}))
        }
        "query_key" => {
            let request: QueryKeyRequest = params(value)?;
            Ok(json!({"key": wallet.query_key(&request.key_type)?}))
        }
        _ => Err(ServiceError::new(METHOD_NOT_FOUND, "Method not found")),
    }
}

// ---------------------------------------------------------------- requests

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RefreshRequest {
    start_height: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct QueryKeyRequest {
    key_type: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GetAddressRequest {
    account_index: u32,
    address_index: Vec<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct CreateAddressRequest {
    account_index: u32,
    count: u32,
    label: String,
}

impl Default for CreateAddressRequest {
    fn default() -> Self {
        Self {
            account_index: 0,
            count: 1,
            label: String::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GetBalanceRequest {
    account_index: u32,
    address_indices: BTreeSet<u32>,
    asset_type: String,
    all_accounts: bool,
    all_assets: bool,
    strict: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GetAccountsRequest {
    tag: String,
    strict_balances: bool,
    regexp: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TransferDestinationParam {
    amount: u64,
    address: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TransferRequestParams {
    destinations: Vec<TransferDestinationParam>,
    account_index: u32,
    subaddr_indices: BTreeSet<u32>,
    subtract_fee_from_outputs: BTreeSet<u32>,
    priority: u32,
    ring_size: u64,
    unlock_time: u64,
    payment_id: String,
    get_tx_key: bool,
    get_tx_keys: bool,
    source_asset: String,
    destination_asset: String,
    do_not_relay: bool,
    get_tx_hex: bool,
    get_tx_metadata: bool,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct SweepAllRequest {
    address: String,
    account_index: u32,
    subaddr_indices: BTreeSet<u32>,
    subaddr_indices_all: bool,
    priority: u32,
    ring_size: u64,
    outputs: u64,
    unlock_time: u64,
    payment_id: String,
    get_tx_keys: bool,
    below_amount: u64,
    do_not_relay: bool,
    get_tx_hex: bool,
    get_tx_metadata: bool,
    asset_type: String,
}

impl Default for SweepAllRequest {
    fn default() -> Self {
        Self {
            address: String::new(),
            account_index: 0,
            subaddr_indices: BTreeSet::new(),
            subaddr_indices_all: false,
            priority: 0,
            ring_size: 0,
            outputs: 1,
            unlock_time: 0,
            payment_id: String::new(),
            get_tx_keys: false,
            below_amount: 0,
            do_not_relay: false,
            get_tx_hex: false,
            get_tx_metadata: false,
            asset_type: String::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
struct GetTransfersRequest {
    #[serde(rename = "in")]
    incoming: bool,
    out: bool,
    pending: bool,
    failed: bool,
    pool: bool,
    filter_by_height: bool,
    min_height: u64,
    max_height: u64,
    account_index: u32,
    subaddr_indices: BTreeSet<u32>,
    all_accounts: bool,
}

impl Default for GetTransfersRequest {
    fn default() -> Self {
        Self {
            incoming: false,
            out: false,
            pending: false,
            failed: false,
            pool: false,
            filter_by_height: false,
            min_height: 0,
            max_height: CRYPTONOTE_MAX_BLOCK_NUMBER,
            account_index: 0,
            subaddr_indices: BTreeSet::new(),
            all_accounts: false,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TxidRequest {
    txid: String,
    account_index: u32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CheckTxKeyRequest {
    txid: String,
    tx_key: String,
    address: String,
}

// ---------------------------------------------------------------- helpers

fn parse_address(wallet: &WalletService, text: &str) -> Result<Address, ServiceError> {
    let address = Address::decode(text).map_err(|_| {
        ServiceError::new(
            codes::WRONG_ADDRESS,
            format!("WALLET_RPC_ERROR_CODE_WRONG_ADDRESS: {text}"),
        )
    })?;
    if address.network != wallet.network() {
        return Err(ServiceError::new(
            codes::WRONG_ADDRESS,
            format!("WALLET_RPC_ERROR_CODE_WRONG_ADDRESS: {text}"),
        ));
    }
    Ok(address)
}

fn parse_asset(text: &str, default: &str, role: &str) -> Result<Asset, ServiceError> {
    let upper = if text.is_empty() {
        default.to_owned()
    } else {
        text.to_ascii_uppercase()
    };
    Asset::parse_any(&upper)
        .ok_or_else(|| ServiceError::new(0, format!("Invalid {role} asset specified: {upper}")))
}

fn parse_txid(text: &str) -> Result<Hash, ServiceError> {
    from_hex(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Hash)
        .ok_or_else(|| ServiceError::new(codes::WRONG_TXID, "TX ID has invalid format"))
}

fn check_ring_size(ring_size: u64) -> Result<(), ServiceError> {
    if ring_size == 0 || ring_size == zephyr_wallet::DEFAULT_RING_SIZE as u64 {
        Ok(())
    } else {
        Err(ServiceError::new(
            codes::GENERIC_TRANSFER_ERROR,
            format!("ring size {ring_size} is invalid, Zephyr requires ring size 16"),
        ))
    }
}

fn subaddress_index(index: (u32, u32)) -> Value {
    json!({"major": index.0, "minor": index.1})
}

fn tx_key_hex(tx: &BuiltTransaction) -> String {
    tx.all_tx_keys().iter().map(|key| to_hex(&key.0)).collect()
}

// ---------------------------------------------------------------- methods

fn get_address(wallet: &WalletService, request: &GetAddressRequest) -> Result<Value, ServiceError> {
    let count = wallet.subaddress_count(request.account_index)?;
    let indexes: Vec<u32> = if request.address_index.is_empty() {
        (0..count).collect()
    } else {
        request.address_index.clone()
    };
    let mut addresses = Vec::with_capacity(indexes.len());
    for index in indexes {
        if index >= count {
            return Err(ServiceError::new(
                codes::ADDRESS_INDEX_OUT_OF_BOUNDS,
                "address index is out of bound",
            ));
        }
        addresses.push(json!({
            "address": wallet.address(request.account_index, index).encode(),
            "label": wallet.label(request.account_index, index),
            "address_index": index,
            "used": wallet.subaddress_used(request.account_index, index),
        }));
    }
    Ok(json!({
        "address": wallet.address(request.account_index, 0).encode(),
        "addresses": addresses,
    }))
}

fn create_address(
    wallet: &mut WalletService,
    request: &CreateAddressRequest,
) -> Result<Value, ServiceError> {
    if request.count < 1 || request.count > 65_536 {
        return Err(ServiceError::new(
            codes::UNKNOWN_ERROR,
            "Count must be between 1 and 65536.",
        ));
    }
    let mut addresses = Vec::new();
    let mut indices = Vec::new();
    for _ in 0..request.count {
        let index = wallet.add_subaddress(request.account_index, &request.label)?;
        indices.push(index);
        addresses.push(wallet.address(request.account_index, index).encode());
    }
    Ok(json!({
        "address": addresses[0],
        "address_index": indices[0],
        "addresses": addresses,
        "address_indices": indices,
    }))
}

fn get_balance(wallet: &WalletService, request: &GetBalanceRequest) -> Result<Value, ServiceError> {
    let requested = if request.asset_type.is_empty() {
        "ZPH".to_owned()
    } else {
        request.asset_type.to_ascii_uppercase()
    };
    if Asset::parse_any(&requested).is_none() {
        return Err(ServiceError::new(
            0,
            format!("Invalid source asset specified: {requested}"),
        ));
    }
    // ASSET_TYPES then ASSET_TYPES_V2. Legacy tickers have no separate
    // ledger after the audit migration, so they report zero and are skipped.
    let assets: Vec<&str> = if request.all_assets {
        vec![
            "ZEPH", "ZEPHUSD", "ZEPHRSV", "ZYIELD", "ZPH", "ZSD", "ZRS", "ZYS",
        ]
    } else {
        vec![requested.as_str()]
    };
    let accounts: Vec<u32> = if request.all_accounts {
        (0..wallet.account_count()).collect()
    } else {
        wallet.subaddress_count(request.account_index)?;
        vec![request.account_index]
    };
    let mut balances = Vec::new();
    for name in assets {
        let Some(asset) = Asset::parse_any(name).filter(|asset| asset.ticker() == name) else {
            continue;
        };
        let mut total = 0_u64;
        let mut unlocked = 0_u64;
        let mut blocks_to_unlock = 0_u64;
        let mut time_to_unlock = 0_u64;
        let mut per_subaddress = Vec::new();
        for account in &accounts {
            let map = wallet.balance_per_subaddress(asset, *account);
            for balance in map.values() {
                total = total.saturating_add(balance.balance);
                unlocked = unlocked.saturating_add(balance.unlocked);
                blocks_to_unlock = blocks_to_unlock.max(balance.blocks_to_unlock);
                time_to_unlock = time_to_unlock.max(balance.time_to_unlock);
            }
            let indexes: Vec<u32> = if !request.all_accounts && !request.address_indices.is_empty()
            {
                request.address_indices.iter().copied().collect()
            } else {
                map.keys().copied().collect()
            };
            for index in indexes {
                let entry = map.get(&index).cloned().unwrap_or_default();
                per_subaddress.push(json!({
                    "account_index": account,
                    "address_index": index,
                    "address": wallet.address(*account, index).encode(),
                    "balance": entry.balance,
                    "unlocked_balance": entry.unlocked,
                    "label": wallet.label(*account, index),
                    "num_unspent_outputs": entry.outputs,
                    "blocks_to_unlock": entry.blocks_to_unlock,
                    "time_to_unlock": entry.time_to_unlock,
                }));
            }
        }
        if total == 0 {
            continue;
        }
        balances.push(json!({
            "balance": total,
            "unlocked_balance": unlocked,
            "multisig_import_needed": false,
            "per_subaddress": per_subaddress,
            "blocks_to_unlock": blocks_to_unlock,
            "time_to_unlock": time_to_unlock,
            "asset_type": name,
        }));
    }
    Ok(json!({"balances": balances}))
}

fn get_accounts(
    wallet: &WalletService,
    request: &GetAccountsRequest,
) -> Result<Value, ServiceError> {
    let _ = request.strict_balances;
    let registered =
        (0..wallet.account_count()).any(|account| wallet.account_tag(account) == request.tag);
    if !request.tag.is_empty() && !registered && !request.regexp {
        return Err(ServiceError::new(
            codes::UNKNOWN_ERROR,
            format!("Tag {} is unregistered.", request.tag),
        ));
    }
    let mut accounts = Vec::new();
    let mut total = 0_u64;
    let mut total_unlocked = 0_u64;
    for account in 0..wallet.account_count() {
        let tag = wallet.account_tag(account);
        if !request.tag.is_empty() && tag != request.tag {
            continue;
        }
        let map = wallet.balance_per_subaddress(Asset::Zph, account);
        // Saturating, like every other balance total: a crafted wallet file
        // must not be able to overflow (and in debug builds panic) here.
        let balance = map
            .values()
            .map(|entry| entry.balance)
            .fold(0_u64, u64::saturating_add);
        let unlocked = map
            .values()
            .map(|entry| entry.unlocked)
            .fold(0_u64, u64::saturating_add);
        total = total.saturating_add(balance);
        total_unlocked = total_unlocked.saturating_add(unlocked);
        accounts.push(json!({
            "account_index": account,
            "base_address": wallet.address(account, 0).encode(),
            "balance": balance,
            "unlocked_balance": unlocked,
            "label": wallet.label(account, 0),
            "tag": tag,
        }));
    }
    if accounts.is_empty() && request.regexp {
        return Err(ServiceError::new(
            codes::UNKNOWN_ERROR,
            format!("No matches for regex filter {} .", request.tag),
        ));
    }
    Ok(json!({
        "total_balance": total,
        "total_unlocked_balance": total_unlocked,
        "subaddress_accounts": accounts,
    }))
}

fn validate_destinations(
    wallet: &WalletService,
    destinations: &[TransferDestinationParam],
    payment_id: &str,
) -> Result<Vec<Destination>, ServiceError> {
    let mut parsed = Vec::with_capacity(destinations.len());
    let mut integrated = false;
    for destination in destinations {
        let address = parse_address(wallet, &destination.address)?;
        if address.kind == AddressKind::Integrated {
            if !payment_id.is_empty() || integrated {
                return Err(ServiceError::new(
                    codes::WRONG_PAYMENT_ID,
                    "A single payment id is allowed per transaction",
                ));
            }
            integrated = true;
        }
        parsed.push(Destination {
            address,
            amount: destination.amount,
        });
    }
    if parsed.is_empty() {
        return Err(ServiceError::new(
            codes::ZERO_DESTINATION,
            "Transaction has no destination",
        ));
    }
    if !payment_id.is_empty() {
        return Err(ServiceError::new(
            codes::WRONG_PAYMENT_ID,
            "Standalone payment IDs are obsolete. Use subaddresses or integrated addresses instead",
        ));
    }
    Ok(parsed)
}

fn transfer(
    wallet: &mut WalletService,
    request: TransferRequestParams,
    split: bool,
) -> Result<Value, ServiceError> {
    if request.source_asset.is_empty() != request.destination_asset.is_empty() {
        return Err(ServiceError::new(
            0,
            "Missing source or destination asset. Either specify both or neither.",
        ));
    }
    let source = parse_asset(&request.source_asset, "ZPH", "source")?;
    let destination = parse_asset(&request.destination_asset, "ZPH", "destination")?;
    let destinations = validate_destinations(wallet, &request.destinations, &request.payment_id)?;
    check_ring_size(request.ring_size)?;
    if !request.subtract_fee_from_outputs.is_empty() {
        return Err(ServiceError::new(
            codes::GENERIC_TRANSFER_ERROR,
            "subtract_fee_from_outputs is not supported",
        ));
    }
    let built = wallet.transfer(
        source,
        destination,
        destinations,
        request.account_index,
        request.subaddr_indices.iter().copied().collect(),
        request.priority,
        request.unlock_time,
        split,
        request.do_not_relay,
    )?;
    if split {
        return Ok(split_response(
            &built,
            request.get_tx_keys || request.get_tx_key,
            request.get_tx_hex,
        ));
    }
    if built.len() != 1 {
        return Err(ServiceError::new(
            codes::TX_TOO_LARGE,
            "Transaction would be too large.  try /transfer_split.",
        ));
    }
    let tx = &built[0];
    let _ = request.get_tx_metadata;
    Ok(json!({
        "tx_hash": to_hex(&tx.tx_hash.0),
        "tx_key": if request.get_tx_key { tx_key_hex(tx) } else { String::new() },
        "amount": tx.amount,
        "amounts_by_dest": if tx.amounts_by_dest.is_empty() { Value::Null } else { json!({"amounts": tx.amounts_by_dest}) },
        "fee": tx.fee,
        "weight": tx.weight,
        "tx_blob": if request.get_tx_hex { to_hex(&tx.blob()) } else { String::new() },
        "tx_metadata": "",
        "multisig_txset": "",
        "unsigned_txset": "",
        "spent_key_images": {"key_images": tx.spent_key_images.iter().map(|image| to_hex(&image.0)).collect::<Vec<_>>()},
    }))
    .map(strip_null)
}

fn strip_null(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, value)| !value.is_null())
                .collect(),
        ),
        other => other,
    }
}

fn split_response(built: &[BuiltTransaction], keys: bool, hex: bool) -> Value {
    let amounts_by_dest: Vec<Value> = built
        .iter()
        .map(|tx| json!({"amounts": tx.amounts_by_dest}))
        .collect();
    let has_amounts = built.iter().any(|tx| !tx.amounts_by_dest.is_empty());
    let mut response = json!({
        "tx_hash_list": built.iter().map(|tx| to_hex(&tx.tx_hash.0)).collect::<Vec<_>>(),
        "tx_key_list": if keys { built.iter().map(tx_key_hex).collect::<Vec<_>>() } else { Vec::new() },
        "amount_list": built.iter().map(|tx| tx.amount).collect::<Vec<_>>(),
        "fee_list": built.iter().map(|tx| tx.fee).collect::<Vec<_>>(),
        "weight_list": built.iter().map(|tx| tx.weight).collect::<Vec<_>>(),
        "tx_blob_list": if hex { built.iter().map(|tx| to_hex(&tx.blob())).collect::<Vec<_>>() } else { Vec::new() },
        "tx_metadata_list": Vec::<String>::new(),
        "multisig_txset": "",
        "unsigned_txset": "",
        "spent_key_images_list": built.iter().map(|tx| json!({"key_images": tx.spent_key_images.iter().map(|image| to_hex(&image.0)).collect::<Vec<_>>()})).collect::<Vec<_>>(),
    });
    if has_amounts {
        response["amounts_by_dest_list"] = Value::Array(amounts_by_dest);
    }
    response
}

fn sweep_all(wallet: &mut WalletService, request: &SweepAllRequest) -> Result<Value, ServiceError> {
    let asset = parse_asset(&request.asset_type, "ZPH", "source")?;
    let destinations = validate_destinations(
        wallet,
        &[TransferDestinationParam {
            amount: 0,
            address: request.address.clone(),
        }],
        &request.payment_id,
    )?;
    if request.outputs < 1 {
        return Err(ServiceError::new(
            codes::TX_NOT_POSSIBLE,
            "Amount of outputs should be greater than 0.",
        ));
    }
    check_ring_size(request.ring_size)?;
    let subaddr_indices: Vec<u32> = if request.subaddr_indices_all {
        Vec::new()
    } else {
        request.subaddr_indices.iter().copied().collect()
    };
    let built = wallet.sweep_all(
        asset,
        destinations[0].address,
        request.account_index,
        subaddr_indices,
        request.priority,
        request.outputs as usize,
        request.below_amount,
        request.unlock_time,
        request.do_not_relay,
    )?;
    let _ = request.get_tx_metadata;
    Ok(split_response(
        &built,
        request.get_tx_keys,
        request.get_tx_hex,
    ))
}

fn transfer_entry(entry: &HistoryEntry) -> Value {
    let record = &entry.record;
    let mut value = json!({
        "txid": to_hex(&record.txid.0),
        "payment_id": record.payment_id,
        "asset_type": record.asset.ticker(),
        "height": record.height,
        "timestamp": record.timestamp,
        "amount": record.amount,
        "amounts": record.amounts,
        "fee": record.fee,
        "note": record.note,
        "destinations": record.destinations.iter().map(|destination| json!({"amount": destination.amount, "address": destination.address})).collect::<Vec<_>>(),
        "type": record.type_name(),
        "unlock_time": record.unlock_time,
        "locked": entry.locked,
        "subaddr_index": subaddress_index(record.subaddr_index),
        "subaddr_indices": record.subaddr_indices.iter().copied().map(subaddress_index).collect::<Vec<_>>(),
        "address": record.address,
        "double_spend_seen": record.double_spend_seen,
    });
    if entry.confirmations != 0 {
        value["confirmations"] = json!(entry.confirmations);
    }
    if entry.suggested_confirmations_threshold != 0 {
        value["suggested_confirmations_threshold"] = json!(entry.suggested_confirmations_threshold);
    }
    value
}

fn get_transfers(
    wallet: &WalletService,
    request: &GetTransfersRequest,
) -> Result<Value, ServiceError> {
    let (min_height, max_height) = if request.filter_by_height {
        (request.min_height, request.max_height)
    } else {
        (0, CRYPTONOTE_MAX_BLOCK_NUMBER)
    };
    let account = if request.all_accounts {
        None
    } else {
        wallet.subaddress_count(request.account_index)?;
        Some(request.account_index)
    };
    let mut buckets: [Vec<Value>; 5] = Default::default();
    for entry in wallet.history(account) {
        let record = &entry.record;
        let bucket = match record.kind {
            TransferKind::In | TransferKind::Block if request.incoming => 0,
            TransferKind::Out if request.out => 1,
            TransferKind::Pending if request.pending => 2,
            TransferKind::Failed if request.failed => 3,
            TransferKind::Pool if request.pool => 4,
            _ => continue,
        };
        if matches!(
            record.kind,
            TransferKind::In | TransferKind::Block | TransferKind::Out
        ) && (record.height <= min_height || record.height > max_height)
        {
            continue;
        }
        if !request.subaddr_indices.is_empty()
            && !record
                .subaddr_indices
                .iter()
                .any(|index| request.subaddr_indices.contains(&index.1))
        {
            continue;
        }
        buckets[bucket].push(transfer_entry(&entry));
    }
    let [incoming, out, pending, failed, pool] = buckets;
    Ok(json!({"in": incoming, "out": out, "pending": pending, "failed": failed, "pool": pool}))
}

fn get_transfer_by_txid(
    wallet: &WalletService,
    request: &TxidRequest,
) -> Result<Value, ServiceError> {
    let txid = parse_txid(&request.txid)?;
    wallet.subaddress_count(request.account_index)?;
    let transfers: Vec<Value> = wallet
        .history(Some(request.account_index))
        .iter()
        .filter(|entry| entry.record.txid == txid)
        .map(transfer_entry)
        .collect();
    let Some(first) = transfers.first().cloned() else {
        return Err(ServiceError::new(
            codes::WRONG_TXID,
            "Transaction not found.",
        ));
    };
    Ok(json!({"transfer": first, "transfers": transfers}))
}

fn get_tx_key(wallet: &WalletService, request: &TxidRequest) -> Result<Value, ServiceError> {
    let txid = parse_txid(&request.txid)?;
    let keys = wallet.tx_keys(&txid)?;
    Ok(json!({"tx_key": keys.iter().map(|key| to_hex(&key.0)).collect::<String>()}))
}

fn check_tx_key(
    wallet: &WalletService,
    request: &CheckTxKeyRequest,
) -> Result<Value, ServiceError> {
    parse_txid(&request.txid)?;
    let text = &request.tx_key;
    if text.len() < 64 || text.len() % 64 != 0 {
        return Err(ServiceError::new(
            codes::WRONG_KEY,
            "Tx key has invalid format",
        ));
    }
    let mut keys = Vec::with_capacity(text.len() / 64);
    for start in (0..text.len()).step_by(64) {
        let bytes = text
            .get(start..start + 64)
            .and_then(|chunk| from_hex(chunk).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .and_then(|bytes| SecretKey::from_bytes(bytes).ok())
            .ok_or_else(|| ServiceError::new(codes::WRONG_KEY, "Tx key has invalid format"))?;
        keys.push(bytes);
    }
    let address = Address::decode(&request.address)
        .ok()
        .filter(|address| address.network == wallet.network())
        .ok_or_else(|| ServiceError::new(codes::WRONG_ADDRESS, "Invalid address"))?;
    let (received, in_pool, confirmations) =
        wallet.check_tx_key(&request.txid, &keys[0], &keys[1..], &address)?;
    Ok(json!({
        "received_assets": received.keys().collect::<Vec<_>>(),
        "received_amounts": received.values().collect::<Vec<_>>(),
        "in_pool": in_pool,
        "confirmations": confirmations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epee_json_drops_empty_arrays_only() {
        let value = json!({"a": [], "b": {"c": [], "d": 0, "e": ""}, "f": [{"g": []}]});
        assert_eq!(epee_json(value), json!({"b": {"d": 0, "e": ""}, "f": [{}]}));
    }

    #[test]
    fn version_matches_cxx_macro() {
        assert_eq!(WALLET_RPC_VERSION, 65_563);
    }
}
