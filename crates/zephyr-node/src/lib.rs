//! Pure Rust Zephyr node storage, consensus validation, and restricted
//! JSON-RPC surface.
//!
//! The storage layer is a transactional `redb` database with no `unsafe` in
//! this crate. The validator replays block headers, pricing records, and Djed
//! reserve transitions deterministically. The RPC surface is intentionally
//! restricted to the read-only methods needed by the differential harness.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod storage;
pub mod validator;

pub use storage::{
    from_hex, to_hex, BlockRecord, ChainTip, Hash32, HeightMeta, NodeError, NodeStore,
    ReserveSnapshot,
};
pub use validator::{
    block_id_from_parts, build_reserve_snapshot, median_timestamp, BlockRewards, BlockValidator,
    ChainLink, FixedDifficultyVerifier, PowVerifier, PricingRecordSource, ReserveDelta,
    TxClassification, TxOutcome, ValidationContext, ValidationError, ValidatorConfig,
    BLOCK_FUTURE_TIME_LIMIT, TIMESTAMP_CHECK_WINDOW,
};

use serde_json::{json, Value};
use zephyr_primitives::Network;

impl NodeStore {
    /// Dispatch a restricted read-only JSON-RPC method.
    pub fn handle_rpc(&self, method: &str, params: &Value) -> Result<Value, NodeError> {
        match method {
            "get_info" => self.rpc_get_info(),
            "get_block_header_by_height" => self.rpc_get_header(params),
            "get_block" => self.rpc_get_block(params),
            "get_transactions" => self.rpc_get_transactions(params),
            "get_reserve_info" => self.rpc_get_reserve_info(),
            other => Err(NodeError::MethodNotFound(other.to_owned())),
        }
    }

    fn rpc_get_info(&self) -> Result<Value, NodeError> {
        let (height, hash) = self.tip()?.unwrap_or((0, [0_u8; 32]));
        Ok(json!({
            "status": "OK",
            "height": height,
            "top_block_hash": to_hex(&hash),
            "nettype": self.network()?.map_or("undefined", Network::as_str),
            "restricted": true,
        }))
    }

    fn rpc_get_header(&self, params: &Value) -> Result<Value, NodeError> {
        let height = params
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| NodeError::BadRequest("height is required".to_owned()))?;
        let header: Value = serde_json::from_str(&self.get_header_json(height)?)?;
        Ok(json!({
            "status": "OK",
            "header": header,
        }))
    }

    fn rpc_get_block(&self, params: &Value) -> Result<Value, NodeError> {
        let height = params
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| NodeError::BadRequest("height is required".to_owned()))?;
        let blob = self.get_block(height)?;
        let block_json = self.get_block_json(height).unwrap_or_default();
        Ok(json!({
            "status": "OK",
            "blob": to_hex(&blob),
            "json": block_json,
            "block_size": blob.len(),
        }))
    }

    fn rpc_get_transactions(&self, params: &Value) -> Result<Value, NodeError> {
        let hashes = params
            .get("txs_hashes")
            .and_then(Value::as_array)
            .ok_or_else(|| NodeError::BadRequest("txs_hashes is required".to_owned()))?;
        let mut transactions = Vec::with_capacity(hashes.len());
        for hash in hashes {
            let text = hash
                .as_str()
                .ok_or_else(|| NodeError::BadRequest("tx hash must be a string".to_owned()))?;
            let bytes = from_hex(text)?;
            let hash: [u8; 32] = bytes.try_into().map_err(|_| NodeError::InvalidHash)?;
            let blob = self.get_transaction(&hash)?;
            transactions.push(json!({
                "tx_hash": to_hex(&hash),
                "as_hex": to_hex(&blob),
                "block_height": null,
            }));
        }
        Ok(json!({
            "status": "OK",
            "txs": transactions,
        }))
    }

    fn rpc_get_reserve_info(&self) -> Result<Value, NodeError> {
        match self.reserve_info()? {
            Some(text) => Ok(serde_json::from_str(&text)?),
            None => Err(NodeError::NotFound("reserve info".to_owned())),
        }
    }
}
