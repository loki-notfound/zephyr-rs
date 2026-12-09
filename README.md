# zephyr-rs

A clean-room Rust implementation of the [Zephyr Protocol](https://github.com/ZephyrProtocol/zephyr) node, wallet, and wallet RPC. It aims to match the C++ reference on HF11 wire format, consensus, and JSON-RPC.

- **Memory safety:** `#![forbid(unsafe_code)]` in all 10 workspace crates.
- **Pure Rust:** the core and wallet crates have no C/C++ dependencies.
- **RandomX PoW by default:** RandomX lives in the separate `zephyr-pow` crate (`Cuprate/randomx-rs`). The `zephyrd-rs` build turns it on by default; library users get the pure Rust node.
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
cargo build --release -p zephyr-node
zephyrd-rs --network mainnet --data-dir ./zephyr-data \
    --add-exclusive-node 127.0.0.1:17766 \
    --rpc-bind-ip 127.0.0.1 --rpc-bind-port 17767
```

The default build checks each synced block and reorg candidate with RandomX in light mode, using 256 MiB per seed, and `get_info` reports `untrusted: false`. Building it needs CMake and a C++ compiler.

`--no-default-features --features std` builds a pure Rust node that skips PoW checks and reports `untrusted: true`. It refuses to run mainnet unless you pass `--allow-untrusted-no-pow`.

Checkpoints are enforced on every block and reorg. The C++ reference ships no mainnet checkpoint beyond genesis, so on mainnet you can pin your own in `<data-dir>/checkpoints.json`, in the C++ `hashlines` format. The upstream mainnet oracle key is RSA-512; it is kept for consensus parity and the node warns about it at startup.

### Import a C++ chain

`zephyrd-rs import-raw --input ./blockchain.raw --network mainnet --data-dir ./zephyr-data` migrates a `zephyr-blockchain-export` file into `chain.redb`.
By default every block passes full consensus validation and RandomX PoW.
`--trusted-import` skips PoW and RingCT signatures for a file exported from your own node, but still checks linkage, heights and every ledger table.
Commits land in batches of `--batch-size` blocks, and a rerun resumes after the last stored block.

### Wallet RPC

```sh
cargo build --release -p zephyr-wallet-rpc
zephyr-wallet-rpc --keys-file ./wallet.keys.json --encrypt-keys-file
zephyr-wallet-rpc --wallet-file ./wallet.json --keys-file ./wallet.keys.json \
    --password-file ./wallet.password --rpc-login-file ./rpc.login \
    --daemon-address http://127.0.0.1:17767 --rpc-bind-port 17768
```

- It is a drop-in replacement for the C++ `zephyr-wallet-rpc` method schemas.
- The wallet file and keys file are encrypted at rest with Argon2id and XChaCha20-Poly1305. The password comes from `--password-file`, `ZEPHYR_WALLET_PASSWORD`, or a terminal prompt. A plaintext wallet needs `--allow-plaintext-wallet`.
- `--encrypt-keys-file` encrypts a plaintext keys file (`spend_secret_key`, `view_secret_key`) in place. Password, login, and keys files must be readable only by their owner.
- Digest auth is on by default. Use `--rpc-login-file` or `ZEPHYR_RPC_LOGIN` rather than `--rpc-login`, which shows up in the process list. Pass `--disable-rpc-login` to turn auth off.
- `--rpc-bind-ip` takes a literal IP address. A non-loopback address needs `--confirm-external-bind`.
- Daemon pricing records must carry a valid oracle signature before the wallet builds a conversion.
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
cargo clippy -p zephyr-node --no-default-features --all-targets -- -D warnings
cargo test --workspace
cargo test -p zephyr-node --no-default-features
cargo test -p zephyr-pow
cargo build --release -p zephyr-node
```

## License

MIT
