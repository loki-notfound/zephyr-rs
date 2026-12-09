# AGENTS.md for zephyr-rs

A guide for AI agents and contributors. zephyr-rs is a clean-room Rust implementation of the Zephyr Protocol node, wallet and wallet RPC. It matches the C++ reference on HF11 wire format, consensus and JSON-RPC.

## Hard rules

1. Every crate keeps `#![forbid(unsafe_code)]`. Never remove it, never add `unsafe`, and never add `#[allow(unsafe_code)]`.
2. Target HF11 only. Do not implement or plan for HF12 rules.
3. The consensus constraints `ZEPH-CSB-001` through `ZEPH-CSB-006` are pinned. Do not change their behavior.
4. Match the C++ reference byte for byte on wire format and JSON-RPC schemas. When in doubt, the reference wins.
5. Only `zephyr-pow` may have C or C++ dependencies. The other 9 crates stay pure Rust, and the `randomx` dependency must never reach them.
6. Never commit `spend_secret_key` or `view_secret_key` material, or key files.

## Workspace (10 crates)

| Crate | Purpose |
| --- | --- |
| `zephyr-primitives` | Constants, assets, amounts, varints, binary codecs |
| `zephyr-oracle` | Pricing records, RSA signature verification |
| `zephyr-djed` | Reserve ratio, conversion and fee math |
| `zephyr-crypto` | Keys, addresses, CLSAG, Bulletproofs+, RingCT verification |
| `zephyr-wallet` | Multi-asset scanning, decoy selection, transaction builder |
| `zephyr-http` | Bounded HTTP/1.1 server with Digest auth |
| `zephyr-node` | Storage (`redb`), consensus, Levin P2P, `zephyrd-rs` binary |
| `zephyr-wallet-rpc` | Daemon client, drop-in wallet RPC binary |
| `zephyr-diff-oracle` | Golden vectors, differential test helpers |
| `zephyr-pow` | Isolated RandomX verification, the only C++ link |

## RandomX isolation

- `zephyr-pow` wraps RandomX (`Cuprate/randomx-rs`). It needs CMake and a C++ compiler.
- `randomx` is a default feature of `zephyr-node`. Blocks and reorg candidates are checked in light mode (256 MiB per seed), and `get_info` reports `untrusted: false`.
- The workspace dependency on `zephyr-node` sets `default-features = false`, so library users such as `zephyr-diff-oracle` stay pure Rust.
- A `--no-default-features` node skips PoW checks, reports `untrusted: true`, and refuses mainnet unless `--allow-untrusted-no-pow` is passed.

## Verification

Run all of these before you propose a change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p zephyr-node --no-default-features --all-targets -- -D warnings
cargo test --workspace
cargo test -p zephyr-node --no-default-features
cargo test -p zephyr-pow
cargo build --release -p zephyr-node
```

## Parity and vectors

- `docs/SECURITY_PARITY_MATRIX.md` tracks HF11 parity against `zephyr-security-benchmark`. Read it before you touch consensus, crypto or RPC code, and update it when parity status changes.
- `vectors/` holds golden vectors pinned by `vectors/SHA256SUMS`. Refresh them only with `python3 tools/extract_vectors.py`, then review the checksum diff. Never edit vectors by hand.
- Set `ZEPHYR_REF_RPC_URL` to compare against a live reference node.

## Operational notes

- The wallet RPC turns on Digest auth by default. Do not weaken that default.
- The consensus verifier must check every transaction before relay.
- Only the owner may read the wallet keys file. Wallet keys and state files are encrypted at rest by default; do not weaken that default.
- Never add checkpoints that were not read from the reference source or recomputed from it.
