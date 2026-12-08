I have what I need. Here is the review.

# Checkpoint 05c - Fable mid-build review of zephyr-rs (00..05b) and prompt sanity for 06/07

Scope note: `../reference/zephyr` and `../reference/cuprate` are not present in this copy, so wire checks are against the Rust code and my knowledge of the C++ layout. Items marked **verify** need a one-line confirmation against the reference tree before 06 starts.

## Part A - Code and architecture review

### A1. Wire and consensus drift risks

1. **P2P shadow sync commits blocks with zero consensus validation.** `LevinClient::commit_entry` (`crates/zephyr-node/src/p2p.rs:1233-1323`) checks only block id, prev link, and tx hashes. It never calls `BlockValidator` (`validator.rs:645`), so hard-fork version, timestamp median, pricing-record structure, oracle RSA signature, Djed reserve rules, and PoW are all skipped. It also stores `record.reserve = None`, so `get_reserve_info` on a synced store always falls back to the cached snapshot path (`rpc.rs:336-344`). A single exclusive peer can feed any chain. This is the main gap 06 (devnet verification) and 07 (hardening) will hit.
2. **Unknown RingCT types are accepted by the parser.** `rct_base_size` (`crates/zephyr-primitives/src/types.rs:758-797`) returns a Full-style layout for any type byte 7..255. The C++ `serialize_rctsig_base` rejects unknown types. A tx with type 7 parses, hashes, and is committed by P2P, where C++ rejects it. Add `other => Err(CodecError::UnknownVariantTag(other))`.
3. **maskSums presence rule (verify).** `types.rs:792` appends 64 bytes only when `amount_burnt > 0 && amount_minted > 0`. Confirm against Zephyr `rctTypes.h` that maskSums is conditional on the conversion fields rather than on `type == RCTTypeBulletproofPlus`, and that HF6+ still serialises exactly two keys. The devnet vectors cover this only if they contain both a plain BPP transfer and a conversion at HF6+.
4. **Block header RPC `rewards` is always `[]` and `reward` sums outputs across assets** (`rpc.rs:509, 516`; `p2p.rs:1295-1300`). From HF6 the coinbase carries ZSD yield outputs, so `reward` mixes ZPH and ZSD atomic units. Verify the C++ `block_header_response::rewards` shape and populate it per asset.
5. **Wallet unlock rule ignores `unlock_time`.** `BalanceTracker::balances_at` (`crates/zephyr-wallet/src/ledger.rs:208-213`) uses fixed 10 or 60 block ages; `OwnedOutput` has no `unlock_time` field (`transaction.rs:80-101`). C++ `is_transfer_unlocked` also honours the tx `unlock_time` (height or timestamp form). 06's decoy selection and spendability depend on this.
6. **Duplicated LWMA plumbing.** `p2p.rs:1325-1351` and `rpc.rs:584-610` carry identical retarget code, while `BlockValidator::difficulty` (`validator.rs:768-772`) can only return a fixed difficulty. Move the store-backed retarget into `difficulty.rs` and let the validator call it, otherwise 07 will patch three copies.

### A2. Architectural friction for 06 and 07

7. **No daemon surface a wallet can sync from.** `zephyr-node` RPC exposes only `get_info`, headers, `get_block`, `get_transactions` (and that one returns `block_height: null`, `rpc.rs:461`). There is no `/get_blocks.bin`, `/get_hashes.bin`, `/get_o_indexes.bin`, `/get_outs.bin`, `get_output_distribution`, `get_fee_estimate`, or `send_raw_transaction`. 06's wallet-rpc must therefore ship its own daemon client against C++ `zephyrd`, and the prompt should say so explicitly (see B1).
8. **RingCT is opaque bytes.** `Transaction` keeps `rct_base`/`rct_prunable` as `Vec<u8>` (`types.rs:473-482`). 06 needs typed `RctSigBase` (fee, ecdhInfo, outPk, maskSums), `Clsag`, `BulletproofPlus`, and pseudoOuts, plus the `get_pre_mlsag_hash` message. Decide the home now: a `zephyr-primitives::rct` module keeping byte-exact round trip, with proofs verified in `zephyr-crypto`.
9. **`zephyr-crypto` lacks the building blocks 06 assumes.** Only key derivation, subaddresses, view tags, ECDH decode, key images, base58 exist (`crates/zephyr-crypto/src/lib.rs`). Missing: Pedersen `H`, commitment helpers, `hash_to_scalar` with domain tags for CLSAG, multiscalar multiplication wrappers, and any RNG (no `rand_core`/`getrandom` in `Cargo.toml`). `Scalar` leaks through `derivation_to_scalar` (`lib.rs:167`) while everything else wraps in `SecretKey`; pick one convention before CLSAG lands.
10. **Wallet state is not a wallet.** `BalanceTracker` is an in-memory `Vec` with O(n) dedupe per insert (`ledger.rs:97, 143`), no persistence, no transfer history, no payment ids, fees, or timestamps. 06's `get_transfers`, `store`, `refresh` need a persisted ledger with incoming/outgoing records. Subaddress matching is linear per output (`scanner.rs:156-168`); C++ uses a map keyed on `P - Hs(8rA||i)G`.
11. **HTTP layer is single-threaded and hand-rolled.** `RpcServer::run` handles one connection at a time (`rpc.rs:710-725`). 06 requires Digest auth (needs an MD5 crate), bounded concurrency, and timeouts. Either extract `HttpRequest`/`write_response` into a small shared module both binaries use, or pick one tiny HTTP dependency for both.
12. **Workspace bookkeeping.** `zephyr-diff-oracle` is a member crate but absent from the crate lists in 05c, 06, and 07. `docs/` does not exist in `zephyr-rs`, yet 05c and 07 write into it. `zephyr-wallet` has `serde` only as a dev-dependency.

### A3. Panic, DoS, and OOM paths in untrusted input

| Where | Issue |
| --- | --- |
| `rpc.rs:772-784, 809-815` | Slowloris: one byte every 9 s keeps the single server thread busy indefinitely (10 s per-read timeout resets each read). Add a total request deadline and a thread pool or accept loop limit. |
| `rpc.rs:624-625`, `validator.rs:626`, `oracle/src/rules.rs:75` | `median + ...`, `header.timestamp + 120`, `block_timestamp + 120` on peer-supplied `u64` timestamps. Overflow panics in debug and tests; use `saturating_add`. Reachable because P2P does not validate (A1.1). |
| `djed/src/conversion.rs:57` | `current_height - 10` underflows for heights below 10 (debug panic; release wraps and happens to match C++). Use `current_height.saturating_sub(10)`. |
| `p2p.rs:327-329` | `bucket_size_limit` is 100 MB for every command including the pre-handshake response. C++ caps pre-handshake buckets at 256 KB. A hostile exclusive peer can force a 100 MB allocation. |
| `p2p.rs:1198-1202` | `chain.m_block_ids` from the peer is collected in full before chunking: up to ~3 M hashes per round (bounded by the 100 MB bucket). Acceptable, but cap to `BLOCKS_SYNCHRONIZING_MAX_COUNT`-style limits. |
| `rpc.rs:444-463` | `get_transactions` accepts an unbounded `txs_hashes` array (up to 16 MB body); add a count cap like C++ `get_transactions` limits. |
| `types.rs:737-744` | `read_count` guards counts by remaining bytes, good; but `TxOutToScript::read` and `read_varint_vec` still `Vec::with_capacity(count)` before reading. Fine today because count ≤ remaining, keep that invariant documented. |
| `validator.rs:1176-1221` | Five `expect` calls. All are provably unreachable given the preceding checks, but 07 should convert them to `ok_or` so the clippy `-D warnings` gate and future refactors cannot regress. |

Positive notes: varint decoding is canonical and bounded (`varint.rs:29-52`), `Reader` uses checked arithmetic, RSA verification is strict EMSA with no Bleichenbacher slack (`verify.rs:419-451`), and `redb` commits are atomic per block.

## Part B - Edits to fold into prompts 06 and 07

### B1. `prompts/06-wallet2-tx-builder-and-rpc.md`

- **Prerequisites**: add "Fold 05c findings A1.1, A1.2, A1.5, A3 overflow fixes first (small, mechanical)."
- **Scope 1 (tx_builder)**: add "Extend `OwnedOutput` with `unlock_time` and `global_output_index`; replace `BalanceTracker` Vec dedupe with a `HashMap<(tx_hash, index)>`; key subaddress lookup on the derived spend key as `wallet2` does."
- **Scope 2 (crypto)**: name the modules: `crates/zephyr-crypto/src/{pedersen.rs, clsag.rs, bulletproofs_plus.rs}`, add `rand_core` + `getrandom` to workspace deps, and state the `Scalar` wrapping convention. Add a new section **2b**: "Typed RingCT structures in `crates/zephyr-primitives/src/rct.rs` (`RctSigBase`, `RctSigPrunable`, `Clsag`, `BulletproofPlus`, `maskSums`), byte-exact round trip against `vectors/devnet_txs.json`, replacing the opaque `rct_base`/`rct_prunable` fields or sitting beside them with `Transaction::rct()`."
- **New Scope 4a (daemon client)**: "`crates/zephyr-wallet-rpc/src/daemon.rs`: HTTP client for C++ `zephyrd` endpoints `/get_blocks.bin`, `/get_hashes.bin`, `/get_o_indexes.bin`, `/get_outs.bin`, `get_output_distribution`, `get_fee_estimate`, `send_raw_transaction`, encoded with `cuprate-epee-encoding` (already a workspace dep). `zephyr-node` RPC is not a sync source yet."
- **Scope 4 (wallet-rpc)**: fix the layout to a decision: new workspace member `crates/zephyr-wallet-rpc` (add to `Cargo.toml` members and README table), binary `zephyr-wallet-rpc`. Add "Digest auth needs an MD5 dependency; HTTP framing reuses `zephyr_node::rpc::HttpRequest` moved into a shared `crates/zephyr-http` or copied; add a request deadline and a worker pool." Add "Persisted wallet file format for `store`/`refresh` and a transfer history ledger for `get_transfers`."
- **Scope 5**: add "`get_version`, `get_balance`, `transfer` JSON schemas diffed against `wallet_rpc_server_commands_defs.h`; conversion txs tested for all six `TransactionType` variants in `zephyr_djed::TransactionType`."
- **Gates**: add `vectors/SHA256SUMS` must be regenerated if vectors change, and list `zephyr-diff-oracle` among crates.

### B2. `prompts/07-security-benchmark-parity-and-hardening.md`

- **Path fix**: `../zephyr-rs-workrepo/docs/SECURITY_PARITY_MATRIX.md` → `../zephyr-rs/docs/SECURITY_PARITY_MATRIX.md`; add "create `docs/` and move `docs/mid-review-05c.md` there".
- **Crate list**: add `zephyr-diff-oracle` and the `zephyrd-rs`/`zephyr-wallet-rpc` binaries.
- **Pre-seeded `APPLICABLE_FIX_NEEDED` items from 05c** (each with a regression test):
  1. Wire `BlockValidator` into `LevinClient::commit_entry` and store reserve snapshots (p2p.rs:1233).
  2. Reject unknown RingCT types in `rct_base_size` (types.rs:758).
  3. Saturating timestamp arithmetic (rpc.rs:624, validator.rs:626, rules.rs:75) and `tx_pr_height_valid` underflow (conversion.rs:57).
  4. Pre-handshake 256 KB bucket limit in `ZephyrCommand::bucket_size_limit` (p2p.rs:327).
  5. RPC total request deadline, concurrency bound, `txs_hashes` count cap (rpc.rs:710, 772, 444).
  6. Replace `expect` in `classify_assets` with error returns (validator.rs:1176-1221).
  7. Single LWMA implementation in `difficulty.rs` used by p2p, rpc, and validator.
- **Explicit classification rule**: "`pow-verify` is off by default and no RandomX backend exists (validator.rs:14-20). Classify PoW-related benchmark items as `APPLICABLE_FIX_NEEDED` only if a pure-Rust RandomX is in scope; otherwise `SKIPPED` with the reason recorded, never `ELIMINATED_BY_RUST`."
- **Compatibility rule**: add "the parser-strictness fixes above must stay byte-identical for every blob in `vectors/devnet_blocks.json` and `vectors/devnet_txs.json`; run `zephyr-diff-oracle` `vector_parity` after each fix."

Summary: the codec, oracle, and Djed layers are in good shape and well guarded. The two blockers before 06 are that P2P sync bypasses the validator entirely, and that neither the node RPC nor the wallet crate currently offers what a `wallet2` replacement needs to sync and sign. Both prompts should be amended as above before Prompt 06 runs.
