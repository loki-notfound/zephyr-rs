# zephyr-rs

Clean-room Rust implementation of Zephyr Protocol (`zephyrd-rs` and
`zephyr-wallet`) built against the read-only C++ reference at
`../reference/zephyr`.

## Workspace

| Crate | Purpose |
| --- | --- |
| `zephyr-primitives` | Network and hard-fork constants, assets, amounts, varints, binary codecs |
| `zephyr-oracle` | Pricing records v1 to v4, canonical messages, RSA-512 PKCS#1 v1.5 SHA-256 verification |
| `zephyr-djed` | Reserve ratio, 24 hour moving averages, conversion and fee math, HF1 to HF11 rules |
| `zephyr-crypto` | CryptoNote keys, subaddresses, view tags, base58 addresses, Pedersen commitments, CLSAG, Bulletproofs+, and the Zephyr RingCT verifier (`get_pre_mlsag_hash`, `verRctSemanticsSimple2`) |
| `zephyr-wallet` | Multi-asset scanning, unlock rules, persisted ledger and history, gamma decoy selection, and the `wallet2` transaction builder for transfers and all six Djed conversions |
| `zephyr-http` | Bounded HTTP/1.1 framing, worker pool, request deadlines, and epee compatible Digest authentication |
| `zephyr-node` | `redb` storage, consensus replay, native Levin P2P shadow sync, restricted JSON-RPC, and the `zephyrd-rs` binary |
| `zephyr-wallet-rpc` | C++ `zephyrd` daemon client and the drop-in `zephyr-wallet-rpc` JSON-RPC binary |
| `zephyr-diff-oracle` | Golden vector loader, differential assertion helpers, optional live RPC comparison |

## Node binary

`cargo build --release -p zephyr-node` produces `target/release/zephyrd-rs`.

```sh
zephyrd-rs --network mainnet --data-dir ./zephyr-data \
    --add-exclusive-node 127.0.0.1:17766 \
    --rpc-bind-ip 127.0.0.1 --rpc-bind-port 17767
```

The P2P layer reuses `cuprate-levin` and `cuprate-epee-encoding` from
`../reference/cuprate` for Levin framing, fragmentation, size limits, and Epee
binary encoding. Only the Zephyr message bodies are defined locally, copied
field for field from `p2p_protocol_defs.h` and
`cryptonote_protocol_defs.h`. A shadow sync round performs
`COMMAND_HANDSHAKE`, `NOTIFY_REQUEST_CHAIN`, and `NOTIFY_REQUEST_GET_OBJECTS`,
checks each block id, parent link, and transaction hash, runs the full
production `BlockValidator` (RingCT semantics, ring member resolution, CLSAG,
key image double spends, Djed pricing and reserve rules), and commits the
blocks with their output index, spent key images, and reserve snapshots into
`redb`. A heavier peer chain that forks below the local tip is adopted by
popping to the common ancestor; a failed fork restores the original chain.
`COMMAND_TIMED_SYNC` and `COMMAND_PING` are available to the caller. An empty
store is seeded with the network genesis block before the first request,
because the peer validates that the sparse chain history ends at genesis.
Proof of work is not verified without a RandomX backend, so `get_info`
reports `untrusted: true`.

The restricted RPC server answers `GET`/`POST /get_info`, `/getinfo`,
`/get_height`, `/getheight`, and `POST /json_rpc` with `get_info`,
`get_last_block_header`, `get_block_header_by_height`, `get_reserve_info`, and
`hard_fork_info`. Field names and restricted value conventions match
`core_rpc_server.cpp`. Any other JSON-RPC method returns
`-32601 Method not found`.

## Wallet RPC binary

`cargo build --release -p zephyr-wallet-rpc` produces
`target/release/zephyr-wallet-rpc`. It syncs from a C++ `zephyrd` over
`/get_blocks.bin`, `/get_hashes.bin`, `/get_outs.bin`, and
`get_output_distribution`, and serves the `wallet_rpc_server_commands_defs.h`
schemas for `get_version`, `get_height`, `get_address`, `create_address`,
`get_balance`, `get_accounts`, `transfer`, `transfer_split`, `sweep_all`,
`get_transfers`, `get_transfer_by_txid`, `get_tx_key`, `check_tx_key`,
`refresh`, `store`, and `query_key`.

```sh
zephyr-wallet-rpc --wallet-file ./wallet.json --keys-file ./wallet.keys.json \
    --daemon-address http://127.0.0.1:17767 \
    --rpc-bind-port 17768 --rpc-login user:pass
```

The keys file holds `spend_secret_key` and `view_secret_key` hex fields and
must be readable by its owner only. The wallet file is a JSON ledger, not the
C++ encrypted `.keys` format. `--rpc-login` enables Digest authentication with
the epee realm `monero-rpc`; `--disable-rpc-login` must be passed explicitly to
run without it.

Every transaction is checked by the consensus verifier before it is relayed.
`crates/zephyr-wallet-rpc/tests/devnet_live.rs` (ignored by default) checks
the daemon client wire format against a live C++ devnet node and verifies every
captured C++ transaction, CLSAG rings included, against rings fetched from that
node.


## Differential oracle

Golden vectors live in `vectors/` and are covered by `vectors/SHA256SUMS`.
Capture or refresh them with:

```sh
python3 tools/extract_vectors.py
```

The extractor reads the live node at `https://zph-dev.parnote.org` by default,
captures raw block and transaction blobs, a contiguous 900 header pricing
record window, a reserve info snapshot, deterministic wallet vectors generated
by the reference C++ crypto code, and Djed vectors generated by a verbatim port
of the reference conversion functions. Set `ZEPHYR_MAINNET_RPC_URL` or pass
`--mainnet-rpc` to also capture mainnet hard-fork transition blocks.

Set `ZEPHYR_REF_RPC_URL` to enable the optional live comparison test in
`crates/zephyr-diff-oracle`.

## Verification gates

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All pure-Rust crates forbid unsafe code. Storage uses `redb` 2.6.4. RandomX FFI
is intentionally absent and is reserved for a dedicated feature-gated crate.
