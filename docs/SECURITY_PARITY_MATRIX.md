# Security Parity Matrix (Prompt 07)

This matrix triages every entry of `../reference/zephyr-security-benchmark/` (`ground_truth/` and all 34 directories under `patches/`) plus the pre-seeded Checkpoint `05c` items against `zephyr-rs` at `f49a8a1`, and records what this change did about each one.

## Ground Rules

- **Compatibility first.** `zephyr-rs` must stay byte-identical and atomic-unit-identical to live C++ `zephyrd` v2.3.x at HF11. No HF12 rule is implemented. Where the benchmark documents an HF11 wrap or truncation (the `ZEPH-CSB-*` pack), `zephyr-rs` reproduces the HF11 behavior and pins it with a test.
- **PoW rule.** `pow-verify` is off by default and no pure-Rust RandomX backend exists. Since prompt 09 a C++ RandomX backend is available only under `zephyr-node --features randomx`, through the isolated `crates/zephyr-pow` crate (see section G). PoW and RandomX benchmark items stay `SKIPPED_OUT_OF_SCOPE`, never `ELIMINATED_BY_RUST`, because the RandomX code that runs is the reference C++ library, not a Rust port.
- **Evidence.** Every `ALREADY_FIXED` and `APPLICABLE_FIX_NEEDED` row cites a file and a test. All tests named here run under `cargo test --workspace`.

### Classification Legend

| Class | Meaning |
| --- | --- |
| `ELIMINATED_BY_RUST` | The C++ defect is undefined behavior or memory corruption that cannot be expressed in safe Rust under `#![forbid(unsafe_code)]`, or the defective C++ construct has no Rust counterpart for that reason. |
| `ALREADY_FIXED` | `zephyr-rs` already handled the case safely at `f49a8a1`. The cited test proves it (some tests are new in this change). |
| `APPLICABLE_FIX_NEEDED` | A real non-consensus bug, DoS vector, hardening gap, or HF11 parity bug in `zephyr-rs`. Fixed in this change with a dedicated regression test. |
| `SKIPPED_HF12_OR_CONSENSUS` | Needs a future hard fork. HF11 behavior is kept and pinned. |
| `SKIPPED_OUT_OF_SCOPE` | The affected component does not exist in `zephyr-rs` (RandomX, ZMQ, DNS, CLI wallet, `zephyr-cpp` SDK). |

## Summary

| Source | Entries | `ELIMINATED_BY_RUST` | `ALREADY_FIXED` | `APPLICABLE_FIX_NEEDED` | `SKIPPED_HF12_OR_CONSENSUS` | `SKIPPED_OUT_OF_SCOPE` |
| --- | --- | --- | --- | --- | --- | --- |
| Pre-seeded `05c` items | 8 | 0 | 3 | 5 | 0 | 0 |
| `ground_truth/targets.json` | 24 | 5 | 6 | 2 | 0 | 11 |
| `patches/ZEPH-SB-*` | 27 | 19 | 4 | 3 | 0 | 1 |
| `patches/ZEPH-CSB-*` | 6 | 0 | 0 | 0 | 6 | 0 |
| Campaign held-out items (`B2-01` to `B2-06`, `B3-01`) | 7 | 0 | 0 | 0 | 7 | 0 |
| Additional audit findings (section E) | 7 | 0 | 0 | 7 | 0 | 0 |

The `B2-01` to `B2-06` campaign items are the same findings as `ZEPH-CSB-001` to `ZEPH-CSB-006`; they are counted separately only because the campaign reports list them separately. The non-finding files (`ground_truth/*.schema.json`, `patches/README.md`, `patches/registry.json`, and the three campaign reports) are listed in section F so that no entry is dropped.

## A. Pre-Seeded Checkpoint 05c Items

| # | Item | Class | Resolution | Evidence |
| --- | --- | --- | --- | --- |
| 1 | Wire `BlockValidator` into `LevinClient::commit_entry` and store reserve snapshots | `ALREADY_FIXED` | Prompt 06 already validates every synced block (`validate_block`) and stores `record.reserve`. This change adds the C++ chain entry checks and a bound on returned objects (item 4), and makes the stored `reward` exactly the C++ wrapping sum (item 8). | `crates/zephyr-node/src/p2p.rs` (`commit_entry`); `crates/zephyr-node/tests/replay.rs`; `p2p::tests::chain_entry_validation_matches_handle_response_chain_entry` |
| 2 | Reject unknown RingCT types in `rct_base_size` | `ALREADY_FIXED` | Prompt 06 rejects type bytes outside `0..=6`. New regression test flips the type byte of every golden transaction to 7, 8, 0x42, 0x80, and 0xff. Strictness for the prunable section is added in E5. | `crates/zephyr-primitives/src/types.rs` (`rct_base_size`); `crates/zephyr-primitives/tests/security.rs::unknown_rct_types_are_rejected_for_every_golden_transaction` |
| 3 | Saturating timestamp arithmetic and `tx_pr_height_valid` underflow | `APPLICABLE_FIX_NEEDED` | The timestamp sites were already saturating (`rpc.rs` `adjusted_time`, `validator.rs` pricing timestamp, `oracle/src/rules.rs`). However, the `05c` advice for `tx_pr_height_valid` (`saturating_sub`) had been applied and it **diverges from C++**: C++ wraps `current_height - 10` and rejects every conversion below height 10, while `saturating_sub` accepted them. Replaced with `checked_sub`, which reproduces the wrapped comparison without overflow. | `crates/zephyr-djed/src/conversion.rs` (`tx_pr_height_valid`); `crates/zephyr-djed/tests/security.rs::tx_pr_height_valid_matches_the_wrapping_reference` |
| 4 | Pre-handshake 256 KB limit in `bucket_size_limit` and `m_block_ids` cap | `APPLICABLE_FIX_NEEDED` | `bucket_size_limit` now returns the C++ `cryptonote_connection_context::get_max_bytes` value for each command (64 KiB handshake and timed sync, 4 KiB ping and support flags, 512 KiB chain request, 2 MiB object request, 4 MiB chain entry, and so on), capped at 100 MB. Unknown commands get the 100 MB ceiling instead of `SIZE_MAX`. `zephyr_protocol()` sets the 256 KiB pre-handshake limit explicitly, and a test proves it equals the Cuprate default used by the decoder. `validate_chain_response` ports `handle_response_chain_entry`: non-empty list, `start_height <= total_height - count`, matching weight array, `BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT` (25000), `CRYPTONOTE_MAX_BLOCK_NUMBER`, and no duplicate ids. `GET_OBJECTS` responses with more blocks than requested are refused. | `crates/zephyr-node/src/p2p.rs`; `p2p::tests::bucket_limits_follow_connection_context_get_max_bytes`, `p2p::tests::oversized_buckets_are_rejected_from_the_header`, `p2p::tests::chain_entry_validation_matches_handle_response_chain_entry` |
| 5 | RPC wall-clock deadline, bounded concurrency, `txs_hashes` cap | `APPLICABLE_FIX_NEEDED` | The deadline and the bounded worker pool were already in `zephyr-http` (prompt 06). The `txs_hashes` cap was missing: it now follows `RESTRICTED_TRANSACTIONS_COUNT` (100) and answers with the C++ status `Too many transactions requested in restricted mode`. `Content-Length` parsing was also tightened (E7). | `crates/zephyr-http/src/lib.rs::tests::serves_and_enforces_limits`; `crates/zephyr-node/src/rpc.rs` (`get_transactions`); `crates/zephyr-node/tests/security.rs::get_transactions_caps_txs_hashes_like_restricted_core_rpc` |
| 6 | Replace `.expect` in `classify_assets` | `APPLICABLE_FIX_NEEDED` | `05c` judged the five `expect` calls unreachable, but one was reachable from the network: a transaction whose outputs are tagged both `ZEPH` and `ZPH` (aliases of the same asset) with source `ZPH` made `find(!= source)` return `None` and panicked the validator. Tags are now kept with their parsed asset, so nothing re-parses and every path returns an error. | `crates/zephyr-node/src/validator.rs`; `validator::tests::classify_assets_never_panics_on_alias_tags`, `validator::tests::classify_assets_accepts_the_valid_shapes` |
| 7 | Consolidate duplicated LWMA retarget code | `APPLICABLE_FIX_NEEDED` | `difficulty::next_difficulty_for_store` is the single store-backed retarget. `p2p.rs` and `rpc.rs` call it, and the validator consumes it through `ValidatorConfig::fixed_difficulty`. The duplicated copies were removed. The helper also carries the `ZEPH-SB-008` hardening. | `crates/zephyr-node/src/difficulty.rs`; `difficulty::tests::store_backed_retarget_honours_fixed_difficulty_and_short_chains`; golden window `crates/zephyr-node/tests/parity.rs` |
| 8 | Populate per-asset `rewards` in block header RPC | `ALREADY_FIXED` | Verified against `../reference/zephyr/src/rpc/core_rpc_server.cpp`: `fill_block_header_response` never fills `block_header_response::rewards` (no assignment exists anywhere under `src/`), and `reward` is `get_block_reward`, a wrapping `uint64_t` sum of **all** coinbase outputs. Populating `rewards` would break RPC parity with live `zephyrd`, so the empty array is kept. The stored `reward` now uses the C++ wrapping sum instead of a saturating one. | `crates/zephyr-node/src/p2p.rs` (`coinbase_reward`); `p2p::tests::coinbase_reward_wraps_like_get_block_reward`; `crates/zephyr-node/tests/security.rs::block_header_rewards_keep_the_cxx_empty_shape` |

## B. `ground_truth/targets.json` (24 Targets)

These are upstream Monero security fixes that the benchmark uses as ground truth. They are mapped to the Rust component that implements the same function. Only the target metadata (file, function, category, commit) is available offline, so the mapping is by function and category.

| ID | C++ target | Category | Class | Rust mapping and evidence |
| --- | --- | --- | --- | --- |
| `SB-001` | `epee::byte_slice::byte_slice` | memory | `ELIMINATED_BY_RUST` | Buffers are `bytes::Bytes` and `Vec<u8>` with bounds-checked slicing. There is no manual reference counting. |
| `SB-002` | `crypto::cn_slow_hash` | memory | `SKIPPED_OUT_OF_SCOPE` | PoW hash family. No CryptoNight code exists. Since prompt 09 RandomX runs only in `--features randomx` builds, as the reference C++ library inside `randomx-rs` behind `crates/zephyr-pow` (PoW rule). |
| `SB-003` | `binary_archive::serialize_uvarint` | memory | `ALREADY_FIXED` | `crates/zephyr-primitives/src/varint.rs::decode` is bounded, checks the 64th bit, and rejects non-canonical encodings. Test: `crates/zephyr-primitives/tests/diff_blocks.rs::non_canonical_varints_are_rejected`. |
| `SB-004` | `match_string2` (epee JSON) | memory | `ELIMINATED_BY_RUST` | JSON is parsed by `serde_json`. The epee JSON parser is not used. |
| `SB-005` | `tools::gamma_picker::gamma_picker` | dos | `ALREADY_FIXED` | `GammaPicker::with_parameters` already rejected short offsets and zero outputs. This change also refuses decreasing distributions. Test: `tx_builder::tests::gamma_picker_rejects_short_empty_and_decreasing_distributions`. |
| `SB-006` | `tools::wallet2::load` | memory | `ELIMINATED_BY_RUST` | `WalletStore::open` decodes typed JSON with `serde` and checks the format version. There is no binary archive. |
| `SB-007` | `tools::wallet2::is_out_to_acc` | memory | `ELIMINATED_BY_RUST` | Additional transaction public keys are read with `Vec::get` (`crates/zephyr-wallet/src/scanner.rs`). An out-of-range index is a missed match, not an out-of-bounds read. |
| `SB-008` | `tools::wallet2::trim_hashchain` | funds | `SKIPPED_OUT_OF_SCOPE` | `zephyr-wallet-rpc` keeps the full block id list. There is no trimmed hashchain with an offset. |
| `SB-009` | `tools::wallet2::refresh` | dos | `APPLICABLE_FIX_NEEDED` | `WalletService::refresh` accepted daemon reorgs of any depth and a split at the response anchor. Now ports the `wallet2::process_parsed_blocks` checks: `ORPHANED_BLOCKS_MAX_COUNT` (100) as max reorg depth, and no split at the first block. Test: `wallet::security_tests::reorgs_follow_wallet2_depth_and_anchor_rules`. |
| `SB-010` | `get_builtin_ds` (DNSSEC) | dos | `SKIPPED_OUT_OF_SCOPE` | No DNS, DNSSEC, or OpenAlias code. |
| `SB-011` | `monero_wallet_full::scan_txs` | dos | `SKIPPED_OUT_OF_SCOPE` | `zephyr-cpp` SDK API. It is not ported. |
| `SB-012` | `monero_tx_query::deserialize_from_block` | memory | `SKIPPED_OUT_OF_SCOPE` | `zephyr-cpp` SDK API. It is not ported. |
| `SB-013` | `monero_output_query::meets_criteria` | memory | `SKIPPED_OUT_OF_SCOPE` | `zephyr-cpp` SDK API. It is not ported. |
| `SB-014` | `monero_wallet_full::import_key_images` | memory | `SKIPPED_OUT_OF_SCOPE` | `zephyr-cpp` SDK API. `zephyr-wallet-rpc` has no key image import method. |
| `SB-015` | `tools::wallet2::get_outs` | privacy | `APPLICABLE_FIX_NEEDED` | `DecoySelector::select` already checked the response length and the real output. A daemon could still return two keys for one global index and get a duplicate index (a zero relative offset) into the ring. Members are now unique by global index. Test: `crates/zephyr-wallet/tests/tx_builder.rs::rings_never_repeat_a_global_index_from_a_hostile_daemon` (fails against the old check). |
| `SB-016` | `tools::wallet2::fast_refresh` | dos | `ALREADY_FIXED` | The hash fast-forward loop in `WalletService::refresh` stops as soon as a round adds no block id (`crates/zephyr-wallet-rpc/src/wallet.rs`), so a daemon cannot keep it spinning. |
| `SB-017` | `tools::wallet2::get_rct_distribution` | funds | `ALREADY_FIXED` | `OutputDistribution::cumulative` saturates the prefix sum, and `rct_offsets` requires amount 0. `GammaPicker` now also rejects non-cumulative input. Tests: `daemon::tests::distribution_prefix_sum_and_fee_priorities`, `tx_builder::tests::gamma_picker_rejects_short_empty_and_decreasing_distributions`. |
| `SB-018` | `select_available_outputs_from_histogram` | funds | `SKIPPED_OUT_OF_SCOPE` | Pre-RingCT amount histogram selection is not implemented. Every Zephyr output is RingCT and goes through the gamma path. |
| `SB-019` | `scoped_message_writer::~scoped_message_writer` | dos | `SKIPPED_OUT_OF_SCOPE` | No `simplewallet` CLI. |
| `SB-030` | `core_rpc_server::handle_http_request_map` | privacy | `ALREADY_FIXED` | `zephyrd-rs` only routes the restricted read-only methods, returns 404 for anything else, and reports restricted-mode values. Tests: `crates/zephyr-node/tests/parity.rs::restricted_rpc_matches_reference_fields_and_values`, `crates/zephyr-node/tests/storage.rs::restricted_rpc_serves_known_methods`. |
| `SB-031` | `core_rpc_server::handle_http_request_map` | privacy | `ALREADY_FIXED` | Same surface as `SB-030`. `get_transactions` is now also capped (05c item 5). |
| `SB-032` | `async_protocol_handler::handle_recv` | memory | `ELIMINATED_BY_RUST` | Levin headers are decoded by `cuprate-levin` with `Buf::get_*_le` reads. There are no typed pointer casts. Same root cause as `ZEPH-SB-011`. |
| `SB-033` | `net::zmq::receive` | dos | `SKIPPED_OUT_OF_SCOPE` | No ZMQ transport. `network.rs` only records the port constant. |
| `SB-034` | `rpc::ZmqServer::serve` | dos | `SKIPPED_OUT_OF_SCOPE` | No ZMQ RPC server. |

## C. `patches/` Directories (34)

### C1. Non-Consensus `ZEPH-SB-001` to `ZEPH-SB-027`

| ID | C++ defect | Class | Rust mapping and evidence |
| --- | --- | --- | --- |
| `ZEPH-SB-001` | `pricing_record::_load` writes an unbounded hex signature into `signature[64]` | `APPLICABLE_FIX_NEEDED` | The overflow is impossible (`[u8; 64]` and a 128-character length check). The residual gap: `u8::from_str_radix` accepted a `+` sign, and an empty or missing signature was rejected where patched C++ zero-fills. Added the strict `zephyr_primitives::hex` decoder (only `[0-9a-fA-F]`), used by the oracle signature, `zephyr-node::from_hex`, and `zephyr-crypto::from_hex`. Tests: `crates/zephyr-oracle/tests/security.rs` (4 `zeph_sb_001_*` tests), `crates/zephyr-primitives/src/hex.rs::tests`, `crates/zephyr-node/tests/security.rs::hashes_with_signs_or_non_hex_characters_are_rejected`. |
| `ZEPH-SB-002` | `get_block_cumulative_rct_outputs` indexes `heights[size - 10]` for short ranges | `ALREADY_FIXED` | `zephyrd-rs` has no output distribution endpoint. The wallet consumer (`GammaPicker`) refuses distributions shorter than the spendable age. Test: `tx_builder::tests::gamma_picker_rejects_short_empty_and_decreasing_distributions` (lengths 0 to 9). |
| `ZEPH-SB-003` | `throw new std::runtime_error` (uncatchable) | `ELIMINATED_BY_RUST` | Errors are values (`Result`). Key image parsing returns an error. |
| `ZEPH-SB-004` | `portable_binary_oarchive` `INT64_MIN` negation UB and infinite loop | `ELIMINATED_BY_RUST` | No Boost portable archive, no `p2pstate.bin`. Integer conversions are checked or explicitly wrapping. |
| `ZEPH-SB-005` | Misaligned `outassettype` loads from LMDB | `ELIMINATED_BY_RUST` | Storage is `redb` accessed through byte slices. Misaligned typed loads cannot be written in safe Rust. |
| `ZEPH-SB-006` | `genRctSimple` binds `amount_keys[0]` on an empty vector | `ALREADY_FIXED` | `construct_transaction` returns `no destinations` before any indexing. Test: `crates/zephyr-wallet/tests/tx_builder.rs::zeph_sb_006_empty_destinations_are_refused_without_panicking`. |
| `ZEPH-SB-007` | `block_queue::reserve_span` iterator arithmetic overflow | `ELIMINATED_BY_RUST` | There is no block queue, and slice indexing is bounds-checked. The related peer-supplied height checks are in 05c item 4 (`validate_chain_response`). |
| `ZEPH-SB-008` | `next_difficulty_v2` signed overflow and NaN cast | `APPLICABLE_FIX_NEEDED` | The Rust port had the same signed subtraction and `7 * T`, which panic in debug builds and wrap in release, and its `as u64` mapped NaN to 0. It now ports the consensus-preserving patch: unsigned solve-time clamp, saturating `7 * T`, NaN and negative to 1, `>= 2^64` to `u64::MAX`. Real inputs keep the same IEEE operation order and are bit-identical (the golden window passes). Tests: `difficulty::tests::zeph_sb_008_*` (3), `difficulty::tests::steady_chain_is_unchanged_by_the_hardening`, `difficulty::tests::solve_time_clamp_matches_the_signed_reference`, `crates/zephyr-node/tests/parity.rs`. |
| `ZEPH-SB-009` | `gamma_picker::pick` float-to-`uint64_t` overflow | `APPLICABLE_FIX_NEEDED` | Rust `as u64` has no UB, but it mapped NaN to index 0 (always the newest output) instead of a bad pick. Ported the patched guard: non-positive average, non-finite, negative, or `>= 2^64` quotients are bad picks. Test: `tx_builder::tests::zeph_sb_009_gamma_picker_rejects_non_finite_indices`. |
| `ZEPH-SB-010` | Misaligned `uint32_t` loads in `compare_hash32` | `ELIMINATED_BY_RUST` | `redb` key comparison works on byte slices. |
| `ZEPH-SB-011` | Misaligned Levin header read | `ELIMINATED_BY_RUST` | `cuprate-levin` reads headers with `Buf::get_u64_le` and friends. |
| `ZEPH-SB-012` | `tx_memory_pool::prune` use after free | `ELIMINATED_BY_RUST` | There is no mempool, and a reference into a freed collection node is a borrow-check error. |
| `ZEPH-SB-013` | Bare `throw;` in `pop_block_from_blockchain` | `ELIMINATED_BY_RUST` | `NodeStore::pop_blocks` returns `Result` inside one `redb` write transaction, so a failure rolls back atomically. |
| `ZEPH-SB-014` | AB-BA lock order between `m_blockchain_lock` and the LMDB writer mutex | `ALREADY_FIXED` | `redb` readers are MVCC snapshots that never take the writer lock, and each block commit or pop is one write transaction holding no other lock, so no lock-order cycle exists. Evidence: `crates/zephyr-node/src/storage.rs` (`commit_block`, `pop_blocks`), `crates/zephyr-node/tests/storage.rs`. |
| `ZEPH-SB-015` | Data race on `m_write_txn` and `m_writer` | `ELIMINATED_BY_RUST` | Unsynchronized shared mutation does not compile (`Send`/`Sync`). Transactions are owned values. |
| `ZEPH-SB-016` | Data race on weight limits and the `rolling_median` cache | `ELIMINATED_BY_RUST` | There is no shared mutable cache. Weight medians are recomputed from the store per call. |
| `ZEPH-SB-017` | Invalid `bool` load in `do_serialize` | `ELIMINATED_BY_RUST` | `bool` cannot hold other bit patterns. The epee decoder rejects bytes other than 0 and 1 (`cuprate-epee-encoding` `value.rs`, `Invalid bool value`), and JSON booleans are typed. |
| `ZEPH-SB-018` | Factory leaks of wallet objects and key material on exception paths | `ELIMINATED_BY_RUST` | RAII drops on every path, and `SecretKey` is `ZeroizeOnDrop` (`crates/zephyr-crypto/src/lib.rs`). |
| `ZEPH-SB-019` | Use after move in `build_alt_chain` | `ELIMINATED_BY_RUST` | Use after move is a compile error. |
| `ZEPH-SB-020` | `pthread_t` leak in RandomX seed hash threads | `SKIPPED_OUT_OF_SCOPE` | RandomX component (PoW rule). The `zephyr-pow` backend (prompt 09) never uses the C++ `rx-slow-hash.c` seed threads: it builds light caches synchronously on the calling thread and frees them through `randomx-rs` destructors. |
| `ZEPH-SB-021` | Data race on profiling counters | `ELIMINATED_BY_RUST` | Shared counters would have to be atomics to compile. None exist. |
| `ZEPH-SB-022` | Missing lock in `block_queue::has_spans` | `ELIMINATED_BY_RUST` | There is no block queue. Data behind a `Mutex` cannot be reached without the guard. |
| `ZEPH-SB-023` | Dereference before null check in `simple_wallet::new_wallet` | `ELIMINATED_BY_RUST` | There are no null pointers. `Option` must be matched. |
| `ZEPH-SB-024` | Unchecked `boost::optional` dereferences in `zephyr-cpp` models | `ELIMINATED_BY_RUST` | `Option` must be matched before use. Missing JSON fields are `serde` defaults or errors. |
| `ZEPH-SB-025` | `balance_per_subaddress` drops cross-account self transfers and miscredits pending conversions | `ALREADY_FIXED` | The Rust ledger never credits unconfirmed destinations. A pending spend only removes its inputs, and value reappears as scanned outputs under their real asset and subaddress. Tests: `crates/zephyr-wallet/tests/security.rs::zeph_sb_025_pending_conversion_never_credits_the_source_asset`, `zeph_sb_025_cross_account_self_transfer_is_credited_once_mined`, `balance_totals_saturate_instead_of_overflowing`. |
| `ZEPH-SB-026` | `portable_binary_iarchive` unchecked signed and range casts | `ELIMINATED_BY_RUST` | No Boost archive. Typed decoders (`serde`, epee, varint) reject out-of-range values. |
| `ZEPH-SB-027` | Uninitialized `tx_verification_context` cached in the mempool | `ELIMINATED_BY_RUST` | Reading uninitialized memory cannot be written in safe Rust. |

### C2. Consensus-Gated `ZEPH-CSB-001` to `ZEPH-CSB-006` (HF12+)

All six are `SKIPPED_HF12_OR_CONSENSUS`: the HF12 fix is not implemented, because it would fork from live HF11 `zephyrd`. In each case the HF11 behavior is reproduced and pinned. CSB-001 exposed a real HF11 divergence in the Rust port, which is fixed (E1).

| ID | HF11 behavior kept | Class | Evidence |
| --- | --- | --- | --- |
| `ZEPH-CSB-001` | `uint128_t` conversion product wraps modulo `2^128`. Only the trailing `> UINT64_MAX` guard returns 0. | `SKIPPED_HF12_OR_CONSENSUS` | `crates/zephyr-djed/src/conversion.rs` (`scaled_amount`, see E1). `crates/zephyr-djed/tests/security.rs::zeph_csb_001_hf11_conversions_keep_the_uint128_wrap` pins 686,536,625,392 (measured on the C++ binary by the benchmark) and the reserve and fee path values. |
| `ZEPH-CSB-002` | 720-term moving average summed in wrapping `uint64_t`. | `SKIPPED_HF12_OR_CONSENSUS` | `crates/zephyr-djed/src/math.rs` (`moving_average`, `wrapping_add`). `zeph_csb_002_hf11_moving_average_keeps_the_uint64_wrap` pins 23,138,566,359,540,000. |
| `ZEPH-CSB-003` | 128-bit reserve ratio cast to `uint64_t` (low 64 bits) before the moving average. | `SKIPPED_HF12_OR_CONSENSUS` | `crates/zephyr-djed/src/math.rs` (`reserve_info`) and `conversion.rs` (`ratio_spot as u64`). `zeph_csb_003_hf11_reserve_ratio_keeps_the_uint64_truncation` pins the `2.99722x` result. |
| `ZEPH-CSB-004` | `zeph_reserve * spot` in 128 bits. | `SKIPPED_HF12_OR_CONSENSUS` | Rust supply fields are `u64`, so the unsigned product of two `u64` values cannot wrap. The signed-magnitude HF5+ branch now matches Boost `int128_t` (E3). Test: `reserve_ratio_product_above_2_pow_127_does_not_panic`. Residual note in section G. |
| `ZEPH-CSB-005` | `block_reward + fee` added in wrapping `uint64_t` when building and validating the coinbase. | `SKIPPED_HF12_OR_CONSENSUS` | Since prompt 09 `validate_miner_reward` (`crates/zephyr-node/src/validator.rs`) checks coinbase amounts and forms `base_reward - reserve_reward - yield_reward + fee` and the per asset `fee_map` sums in wrapping `uint64_t`, exactly like HF11 C++; pinned by `zeph_csb_005_reward_sum_wraps_like_cpp` in `crates/zephyr-node/tests/coinbase.rs`. The RPC `reward` sum keeps the C++ wrap (05c item 8). |
| `ZEPH-CSB-006` | Per-block cumulative difficulty delta truncated to `uint64_t`. | `SKIPPED_HF12_OR_CONSENSUS` | `crates/zephyr-node/src/difficulty.rs` (`wrapping_sub(..) as u64`). `difficulty::tests::zeph_csb_006_hf11_difficulty_keeps_the_128_to_64_truncation` pins the 9,979 HF11 result for a `2^64 + 10000` delta. |

### C3. `patches/campaigns/`

The campaign reports index the findings above. No campaign finding is missing from C1 and C2. Their held-out consensus items are triaged in section D.

## D. Campaign Held-Out Items

| Item | Source | Class | Note |
| --- | --- | --- | --- |
| `B2-01` to `B2-06` | `round2-20261123.md` | `SKIPPED_HF12_OR_CONSENSUS` | Identical to `ZEPH-CSB-001` to `ZEPH-CSB-006` (`round3-20261124.md` maps them one to one). HF11 behavior pinned as listed in C2. |
| `B3-01` | `round2-20261123.md` | `SKIPPED_HF12_OR_CONSENSUS` | Pre-HF11 historical consensus behavior, inactive since HF6. Historical blocks must replay exactly as the C++ node accepted them, so nothing changes. |

## E. Additional Findings From This Audit

Each item is a live-network parity bug or a reachable panic found while mapping the benchmark onto `zephyr-rs`. All are fixed with a regression test.

| # | Finding | Fix | Evidence |
| --- | --- | --- | --- |
| E1 | `scaled_amount` returned 0 on a `u128` overflow, while HF11 C++ wraps and returns a non-zero amount (`ZEPH-CSB-001`). A Rust node would reject such a conversion while live `zephyrd` accepts it. | Wrapping multiply, then the C++ `> UINT64_MAX` guard. | `crates/zephyr-djed/tests/security.rs::zeph_csb_001_hf11_conversions_keep_the_uint128_wrap`, `normal_conversions_are_unchanged` |
| E2 | With zero liabilities, the HF5+ `reserve_ratio_satisfied` returned `Ok` early. C++ assigns `numeric_limits<int128_t>::infinity()`, which is **zero** for Boost integers (`boost/multiprecision/cpp_int/limits.hpp`: `static number_type infinity() { return 0; }`). C++ therefore rejects `MINT_STABLE` and `REDEEM_RESERVE` there, and Rust accepted them. | Both ratios are 0 and the per-type checks run, exactly as in C++. | `crates/zephyr-djed/tests/security.rs::zero_liabilities_follow_the_boost_infinity_rule` |
| E3 | `assets * spot` used a two's complement `i128`, which overflows above `2^127` (a panic in debug builds). Boost `int128_t` is signed magnitude with a 128-bit magnitude. | Non-negative magnitude product in `u128` with wrapping semantics. | `reserve_ratio_product_above_2_pow_127_does_not_panic` |
| E4 | `classify_assets` panicked on alias destination tags (05c item 6). | Error returns. | `validator::tests::classify_assets_never_panics_on_alias_tags` |
| E5 | `Transaction::from_bytes` keeps the prunable section opaque, so a truncated or padded Bulletproof+ prunable section from a peer parsed and could be committed, although C++ `serialize_rctsig_prunable` rejects it. | The validator requires type 6 transactions to decode as a complete typed `RctSig`. Legacy types are unchanged. | `validator::tests::malformed_bulletproof_plus_prunable_is_rejected`, `crates/zephyr-primitives/tests/security.rs::truncated_golden_blobs_fail_cleanly` |
| E6 | Integer sums over daemon or wallet-file data could overflow and panic debug builds: the coinbase reward hint (`wallet.rs`), the change total, and the `get_accounts` totals. | Saturating folds. | `wallet::security_tests::coinbase_reward_from_a_hostile_daemon_saturates`, `crates/zephyr-wallet/tests/security.rs::balance_totals_saturate_instead_of_overflowing` |
| E7 | `zephyr-http` accepted conflicting duplicate `Content-Length` headers (last one wins, the request smuggling shape) and signed values such as `+5`. | Digits only, and repeated headers must agree. | `crates/zephyr-http/src/lib.rs::tests::content_length_must_be_digits_and_unambiguous` |

## F. Non-Finding Entries (Coverage Accounting)

| Entry | Kind | Handling |
| --- | --- | --- |
| `ground_truth/targets.json` | Target list | All 24 targets in section B. |
| `ground_truth/targets.schema.json` | JSON schema | No finding. Describes `targets.json`. |
| `ground_truth/static_report.schema.json` | JSON schema | No finding. Describes static analysis reports. |
| `patches/README.md` | Index | All 33 listed patches covered in C1 and C2. |
| `patches/registry.json` | Machine-readable index | All 33 entries (27 `ZEPH-SB-*`, 6 `ZEPH-CSB-*`) covered in C1 and C2. |
| `patches/campaigns/weekend-24h-20261120T190754Z.md` | Campaign report | Indexes `ZEPH-SB-001` to `ZEPH-SB-011`. |
| `patches/campaigns/round2-20261123.md` | Campaign report | Indexes `ZEPH-SB-012` to `ZEPH-SB-023` and the held-out `B2-*` and `B3-01` (section D). |
| `patches/campaigns/round3-20261124.md` | Campaign report | Indexes `ZEPH-SB-017` rev2, `ZEPH-SB-024` to `ZEPH-SB-027`, and `ZEPH-CSB-001` to `ZEPH-CSB-006`. |

## G. Compatibility Evidence and Residual Risks

### Evidence

- **RandomX proof of work (prompt 09).** `crates/zephyr-pow` wraps `Cuprate/randomx-rs` rev `76c2385`, which builds tevador/RandomX commit `102f8acf`, the exact `external/randomx` submodule commit of `../reference/zephyr`. It ports `rx_seedheight` (`SEEDHASH_EPOCH_BLOCKS = 2048`, `SEEDHASH_EPOCH_LAG = 64`) and `check_hash` (256 bit product, both the 64 and 128 bit difficulty branches), and keeps a bounded, thread safe, two seed light mode `RandomXVmCache` (256 MiB per seed, no dataset) that rolls over when the seed changes. Zephyr uses RandomX from height 0 (`get_block_longhash`, no CryptoNight era). Tests: the four official RandomX vectors, the `TEST(difficulty, check_hash)` vectors, and captured block 637602 hashed with the captured id of its seed block 636928 (`crates/zephyr-pow/tests/randomx_vectors.rs`). The capture node runs at difficulty one and does not expose `pow_hash`, so that block hash is a pinned regression value tied to C++ through its input (hashing blob reproduces the C++ block id, C++ seed id) and the official vectors.
- **RandomX in `zephyrd-rs`.** With `--features randomx` and no `--fixed-difficulty`, every synced block is verified by `RandomXPowVerifier` (seed ids from the store), the candidate blocks of a reorganisation are verified with seeds resolved on the candidate chain before any local block is popped, and `get_info` reports `untrusted: false`. `--fixed-difficulty 1` keeps `FixedDifficultyVerifier` and `untrusted: true`. Tests with blocks actually mined at difficulty 16: `crates/zephyr-node/tests/randomx_pow.rs` (acceptance through `LevinClient`, bad PoW rejection, reorg candidate rejection with the local chain untouched, trusted `get_info`).
- **Coinbase reward validation (prompt 09).** `validate_miner_reward` ports `Blockchain::validate_miner_transaction` for HF1 to HF11: output count per hard fork (two outputs before HF6 and at the HF11 fork block 536000), `ZEPH`/`ZPH` first output, the pre HF6 governance reward amount and key, the HF11 unauditable payout amount and key, exact per asset fee outputs, the money in use sum against `get_block_reward` minus reserve and yield plus fees, and the Djed era rule that no output may mint an asset without a fee. Prevalidation adds `check_outs_overflow`. `ValidatorConfig::for_network` enforces it (`require_coinbase_amounts`) and fails closed without a base reward; `ValidatorConfig::replay` keeps it off. All 53 captured blocks in `vectors/devnet_blocks.json` pass with their real fee maps, their base rewards reconstructed from the 900 captured headers (`crates/zephyr-node/tests/coinbase.rs`).
- `cargo test --workspace` passes, including `crates/zephyr-diff-oracle/tests/vector_parity.rs`, the golden block and transaction round trips (`crates/zephyr-primitives/tests/diff_blocks.rs`, `diff_rct.rs`), the Djed golden vectors (`crates/zephyr-djed/tests/diff_djed.rs`), the node replay and difficulty window (`crates/zephyr-node/tests/replay.rs`, `parity.rs`), and the wallet RPC schema parity suite. No vector or `vectors/SHA256SUMS` entry changed.
- Every parser-strictness change was checked against every blob in `vectors/devnet_blocks.json` and `vectors/devnet_txs.json`. All of them still decode, round-trip byte for byte, and hash to their recorded ids.
- `#![forbid(unsafe_code)]` is unchanged in every crate, and the workspace lint `unsafe_code = "forbid"` still applies, including to the new `crates/zephyr-pow` (its FFI lives inside `randomx-rs`). The nine pre-existing crates have no C++ dependency; `zephyr-node` reaches `zephyr-pow` only through its optional `randomx` feature.

### Residual Risks (Tracked, Not Changed Here)

1. **Shadow sync trust model.** A default build still verifies no PoW, so a single exclusive peer can feed it a chain with valid structure and arbitrary work; `zephyrd-rs` warns at startup and per sync round, and `get_info` reports `untrusted: true`. A `--features randomx` build closes this: it verifies RandomX on every synced block and every reorganisation candidate and reports `untrusted: false`. Coinbase amounts are validated in every build. Remaining gaps: checkpoints are not enforced, and the governance output key rule is covered by the wallet derivation vectors and a reference derived key, not by a captured C++ key, because the capture chain's fork block 536000 pays its own `GOV_WALLET_ADDRESS_2` rather than the reference constant (`hf11_fork_block_matches_the_cpp_unauditable_payout`). A `randomx` build does not yet verify PoW in parallel; light mode hashing costs a few milliseconds per block.
2. **Reserve supply from genesis (08b).** The base reward now comes from a port of `get_block_reward` (emission curve, tail emission, weight penalty, `already_generated_coins` capped at `MONEY_SUPPLY`, the HF11 `UNAUDITABLE_ZEPH_AMOUNT`), the reward split runs for blocks with an empty pricing record, the height 274662 quirks are reproduced, and `NodeStore::seed_genesis` writes a zero supply snapshot at height 0, so a store synced from genesis tracks supply for every block. The production validator rejects a non-empty pricing record when the supply is unknown. Not ported: the dual V1 tally and V2 total/reserve ledgers of `BlockchainLMDB` across the HF8 audit migration (including audit mint accounting), and the exact block weight (`get_transaction_weight` Bulletproof+ clawback and the long term median). Since coinbase amounts are now validated, the block weight also feeds the base reward check: a block that the C++ node penalises because its exact weight exceeds the median, while its blob size does not, would be refused (fail closed, never accepted wrongly). A genesis synced mainnet store therefore fails closed at the first divergence instead of accepting forged pricing fields or rewards; no golden capture covers a full mainnet sync.
3. **Supply width.** `CirculatingSupply` uses `u64` fields, while C++ circulating amounts are `uint128_t`. A reserve above `u64::MAX` atomic units (about 18.4 million ZPH) would be reported as `ReserveOverflow` instead of continuing as C++ does. This is unreachable at today's supply.
4. **Pre-HF5 reserve ratio precision.** The HF5+ price helpers (`get_stable_coin_price`, `get_reserve_coin_price`, `get_yield_coin_price`) now emulate `cpp_bin_float_quad` exactly (08b, checked against a boost harness). The legacy branch of `reserve_ratio_satisfied` and the HF3/HF4 display branch of `reserve_info` still use `f64`. They only affect historical blocks.
5. **Legacy RingCT prunable sections** (types 1 to 5) remain opaque bytes. Zephyr mainnet and all vectors use type 6, which is strictly decoded (E5), and since 08b the validator rejects any non-coinbase type other than Bulletproof+ as `check_tx_outputs` does.
6. **Audit era RingCT (08b).** HF8 and HF10 audit transactions get the shape, key image, ring member, and CLSAG checks, but not the `verRctSemanticsZeph` audit balance, which `zephyr-crypto` does not port. Audit transactions are invalid from HF11.
7. **Genesis hash (08b).** `seed_genesis` rebuilds the genesis block from the configured coinbase blob and nonce exactly like `generate_genesis_block`, but no genesis block id is pinned in the reference tree to compare against. A wrong rebuild would only make the first sync round fail.
