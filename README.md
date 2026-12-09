# zephyr-rs

A clean-room Rust implementation of the [Zephyr Protocol](https://github.com/ZephyrProtocol/zephyr) node, wallet, and wallet RPC. It aims to match the C++ reference on HF11 wire format, consensus, and JSON-RPC.

- **Memory safety:** `#![forbid(unsafe_code)]` in all 10 workspace crates.
- **Pure Rust:** the core and wallet crates have no C/C++ dependencies.
- **Optional PoW:** RandomX lives in the separate `zephyr-pow` crate (`Cuprate/randomx-rs`). It is only built with `--features randomx`.
- **Storage and P2P:** storage uses `redb`. P2P uses Levin and Epee from [Cuprate](https://github.com/Cuprate/cuprate).

## Workspace

| Crate | Purpose |
| --- | --- |
| `zephyr-primitives` | Constants, assets, amounts, varints, binary codecs |
| `zephyr-oracle` | Pricing records and RSA signature verification |
| `zephyr-djed` | Reserve ratio, conversion and fee math |
| `zephyr-crypto` | Keys, addresses, CLSAG, Bulletproofs+, RingCT verification |
| `zephyr-wallet` | Multi-asset scanning, decoy selection, transaction builder |
| `zephyr-http` | Bounded HTTP/1.1 server with Digest auth |
| `zephyr-node` | Storage, consensus, Levin P2P, `zephyrd-rs` binary |
| `zephyr-wallet-rpc` | Daemon client and drop-in wallet RPC binary |
| `zephyr-diff-oracle` | Golden vectors and differential test helpers |
| `zephyr-pow` | Isolated RandomX verification, the only C++ link |

## Quickstart

### Node

```sh
cargo build --release -p zephyr-node --features randomx
zephyrd-rs --network mainnet --data-dir ./zephyr-data \
    --add-exclusive-node 127.0.0.1:17766 \
    --rpc-bind-ip 127.0.0.1 --rpc-bind-port 17767
```

With `randomx` enabled, the node checks each synced block and reorg candidate with RandomX in light mode, using 256 MiB per seed. `get_info` then reports `untrusted: false`. Building it needs CMake and a C++ compiler.

A default build stays pure Rust and skips PoW checks, so it reports `untrusted: true`.

### Import a C++ chain

`zephyrd-rs import-raw --input ./blockchain.raw --network mainnet --data-dir ./zephyr-data` migrates a `zephyr-blockchain-export` file into `chain.redb`.
By default every block passes full consensus validation, plus RandomX PoW in a `randomx` build.
`--trusted-import` skips PoW and RingCT signatures for a file exported from your own node, but still checks linkage, heights and every ledger table.
Commits land in batches of `--batch-size` blocks, and a rerun resumes after the last stored block.

### Wallet RPC

```sh
cargo build --release -p zephyr-wallet-rpc
zephyr-wallet-rpc --wallet-file ./wallet.json --keys-file ./wallet.keys.json \
    --daemon-address http://127.0.0.1:17767 \
    --rpc-bind-port 17768 --rpc-login user:pass
```

- It is a drop-in replacement for the C++ `zephyr-wallet-rpc` method schemas.
- Only the owner should be able to read the keys file. It holds `spend_secret_key` and `view_secret_key`.
- Digest auth is on by default. Pass `--disable-rpc-login` to turn it off.
- The consensus verifier checks every transaction before relay.

## Security and parity

- `docs/SECURITY_PARITY_MATRIX.md` triages HF11 parity against `zephyr-security-benchmark`.
- `vectors/` holds the golden vectors, pinned by `vectors/SHA256SUMS`. Run `python3 tools/extract_vectors.py` to refresh them.
- Set `ZEPHYR_REF_RPC_URL` to compare against a live reference node.
- Mainnet RandomX P2P sync has been checked against C++ `zephyrd`.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p zephyr-node --all-targets --features randomx -- -D warnings
cargo test --workspace
cargo test -p zephyr-pow
cargo test -p zephyr-node --features randomx
cargo build --release -p zephyr-node --features randomx
```

## License

MIT
