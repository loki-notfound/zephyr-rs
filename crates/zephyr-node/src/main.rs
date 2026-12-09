//! `zephyrd-rs`, the Next Gen Zephyr node binary.
//!
//! The binary is intentionally small: it opens (or creates) a `redb` store,
//! seeds the network genesis block, serves the restricted JSON-RPC surface,
//! and, when one or more `--add-exclusive-node` peers are given, shadow syncs
//! against each peer on a background thread. A failed sync round is logged
//! and retried; it never takes the RPC server down (`ZR-13`).
//!
//! Proof of work:
//!
//! - A default build carries the `randomx` feature. Run without
//!   `--fixed-difficulty`, the node verifies the RandomX proof of work of
//!   every synced block, including the candidate blocks of a reorganisation
//!   before any local block is popped, and `get_info` reports
//!   `untrusted: false`.
//! - With `--fixed-difficulty 1` on a test network, every hash meets the
//!   target, so the structural `FixedDifficultyVerifier` is installed instead
//!   of RandomX (in `randomx` and `pow-verify` builds). A larger fixed
//!   difficulty is checked with real RandomX in a `randomx` build.
//! - A `--no-default-features` build verifies no proof of work. It refuses
//!   to run mainnet (or verify a mainnet import) unless
//!   `--allow-untrusted-no-pow` is given, says so loudly at startup, and
//!   `get_info` reports `untrusted: true`.
//!
//! Checkpoints: the hardcoded table of the network
//! (`zephyr_primitives::checkpoints`) is enforced on every block and every
//! reorganisation. On mainnet, `<data-dir>/checkpoints.json` adds operator
//! checkpoints in the C++ `hashlines` format.
//!
//! ```text
//! cargo build --release -p zephyr-node
//! zephyrd-rs --network mainnet --data-dir ./zephyr-data \
//!     --add-exclusive-node 127.0.0.1:17766 \
//!     --rpc-bind-ip 127.0.0.1 --rpc-bind-port 17767
//! ```
//!
//! `zephyrd-rs import-raw` migrates a `blockchain.raw` written by the C++
//! `zephyr-blockchain-export` into `chain.redb` (see `zephyr_node::import`):
//!
//! ```text
//! zephyrd-rs import-raw --input ./blockchain.raw --network mainnet \
//!     --data-dir ./zephyr-data [--verify | --trusted-import] [--batch-size 1000]
//! ```
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use zephyr_node::import::{import_raw, ImportMode, ImportOptions, DEFAULT_BATCH_SIZE};
use zephyr_node::p2p::{ChainState, LevinClient, SyncReport};
use zephyr_node::rpc::RpcServer;
use zephyr_node::{Checkpoints, NodeStore, SharedPowVerifier};
use zephyr_primitives::Network;

/// Default connection and read timeout for P2P peers.
const DEFAULT_P2P_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause between background sync rounds.
const RESYNC_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Options {
    network: Network,
    data_dir: PathBuf,
    exclusive_nodes: Vec<String>,
    rpc_bind_ip: IpAddr,
    rpc_bind_port: u16,
    fixed_difficulty: Option<u64>,
    allow_untrusted_no_pow: bool,
}

/// Why a build without RandomX may not follow mainnet by default.
const NO_POW_MAINNET_REFUSAL: &str = "this zephyrd-rs build verifies no proof of work \
     (built without the randomx feature), so any peer could feed it a forged mainnet chain; \
     rebuild with default features, or pass --allow-untrusted-no-pow to run untrusted anyway";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("zephyrd-rs: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("import-raw") {
        args.next();
        return run_import(parse_import_options(args)?);
    }
    let options = parse_options(args)?;
    check_policy(&options, cfg!(feature = "randomx"))?;
    std::fs::create_dir_all(&options.data_dir)
        .map_err(|error| format!("cannot create data directory: {error}"))?;
    warn_mainnet_oracle_key(options.network);
    let checkpoints = load_checkpoints(options.network, &options.data_dir)?;

    let store = NodeStore::open(options.data_dir.join("chain.redb"))
        .map_err(|error| format!("cannot open the chain store: {error}"))?;
    match store
        .network()
        .map_err(|error| format!("cannot read the stored network: {error}"))?
    {
        Some(stored) if stored != options.network => {
            return Err(format!(
                "the chain store belongs to {stored}, not {}",
                options.network
            ));
        }
        Some(_) => {}
        None => store
            .set_network(options.network)
            .map_err(|error| format!("cannot record the network: {error}"))?,
    }
    let genesis = store
        .seed_genesis(options.network)
        .map_err(|error| format!("cannot seed the genesis block: {error}"))?;
    eprintln!(
        "zephyrd-rs: genesis {} ready",
        zephyr_node::to_hex(&genesis)
    );

    if options.network == Network::Fakechain {
        eprintln!(
            "zephyrd-rs: fakechain reuses the mainnet network id and receives its hard fork \
             schedule at runtime"
        );
    }
    if let Some(reason) = checkpoints.mismatch(0, &genesis) {
        return Err(format!(
            "the chain store genesis fails its checkpoint: {reason}"
        ));
    }
    let store = Arc::new(store);
    let pow = select_pow(&store, options.fixed_difficulty);
    eprintln!("zephyrd-rs: {}", pow.describe());
    let pow_verified = pow.real;

    if !options.exclusive_nodes.is_empty() {
        let sync_store = Arc::clone(&store);
        let network = options.network;
        let peers = options.exclusive_nodes.clone();
        let fixed_difficulty = options.fixed_difficulty;
        let backend = pow.backend.clone();
        std::thread::spawn(move || loop {
            for address in &peers {
                match sync_peer(
                    &sync_store,
                    network,
                    address,
                    fixed_difficulty,
                    backend.clone(),
                    &checkpoints,
                ) {
                    Ok(report) => {
                        if !report.pow_checked && report.blocks_committed > 0 {
                            eprintln!(
                                "zephyrd-rs: WARNING: {} blocks from {address} were committed \
                                 without proof of work verification",
                                report.blocks_committed
                            );
                        }
                    }
                    Err(message) => {
                        eprintln!("zephyrd-rs: {message}; retrying in {RESYNC_INTERVAL:?}");
                    }
                }
            }
            std::thread::sleep(RESYNC_INTERVAL);
        });
    }

    let address = SocketAddr::new(options.rpc_bind_ip, options.rpc_bind_port);
    let server = RpcServer::bind(address, store, options.network, options.fixed_difficulty)
        .map_err(|error| format!("cannot bind the RPC server on {address}: {error}"))?
        .with_pow_verified(pow_verified);
    eprintln!(
        "zephyrd-rs: {} node serving restricted RPC on {}",
        options.network,
        server.local_addr()
    );
    server.run();
    Ok(())
}

/// Options of `zephyrd-rs import-raw`.
#[derive(Debug)]
struct ImportCli {
    input: PathBuf,
    network: Network,
    data_dir: PathBuf,
    mode: ImportMode,
    batch_size: u64,
    fixed_difficulty: Option<u64>,
    allow_untrusted_no_pow: bool,
}

/// Refuse import option combinations that are unsafe for this build.
fn check_import_policy(cli: &ImportCli, randomx: bool) -> Result<(), String> {
    if cli.fixed_difficulty.is_some() && cli.network == Network::Mainnet {
        return Err(
            "--fixed-difficulty is only allowed on testnet, stagenet, or fakechain".to_owned(),
        );
    }
    if cli.mode == ImportMode::Verify
        && cli.network == Network::Mainnet
        && !randomx
        && !cli.allow_untrusted_no_pow
    {
        return Err(NO_POW_MAINNET_REFUSAL.to_owned());
    }
    Ok(())
}

fn run_import(cli: ImportCli) -> Result<(), String> {
    check_import_policy(&cli, cfg!(feature = "randomx"))?;
    warn_mainnet_oracle_key(cli.network);
    let input = File::open(&cli.input)
        .map_err(|error| format!("cannot open {}: {error}", cli.input.display()))?;
    std::fs::create_dir_all(&cli.data_dir)
        .map_err(|error| format!("cannot create data directory: {error}"))?;
    let store = Arc::new(
        NodeStore::open(cli.data_dir.join("chain.redb"))
            .map_err(|error| format!("cannot open the chain store: {error}"))?,
    );

    let mut options = ImportOptions::new(cli.network);
    options.mode = cli.mode;
    options.batch_size = cli.batch_size;
    options.fixed_difficulty = cli.fixed_difficulty;
    options.checkpoints = load_checkpoints(cli.network, &cli.data_dir)?;
    match cli.mode {
        ImportMode::Verify => {
            let pow = select_pow(&store, cli.fixed_difficulty);
            eprintln!(
                "zephyrd-rs: import-raw verifies every block; {}",
                pow.describe()
            );
            options.pow = pow.backend;
        }
        ImportMode::Trusted => eprintln!(
            "zephyrd-rs: WARNING: --trusted-import skips proof of work and RingCT signature \
             checks; use it only for a blockchain.raw exported from your own node"
        ),
    }

    let report = import_raw(
        &store,
        BufReader::with_capacity(1 << 20, input),
        &options,
        &mut |progress| {
            eprintln!(
                "zephyrd-rs: import-raw height {}, {} imported, {} skipped, {:.1} blocks/s, \
                 {}s elapsed",
                progress.height,
                progress.imported,
                progress.skipped,
                progress.blocks_per_second,
                progress.elapsed.as_secs()
            );
        },
    )
    .map_err(|error| format!("import-raw failed: {error}"))?;
    eprintln!(
        "zephyrd-rs: import-raw done: {} blocks imported, {} already stored, {} durable \
         commits, tip {} at height {}, proof of work {}",
        report.imported,
        report.skipped,
        report.batches,
        zephyr_node::to_hex(&report.tip.1),
        report.tip.0,
        if report.pow_checked {
            "verified"
        } else {
            "NOT verified"
        }
    );
    Ok(())
}

fn parse_import_options(args: impl Iterator<Item = String>) -> Result<ImportCli, String> {
    let mut input = None;
    let mut network = Network::Mainnet;
    let mut data_dir = PathBuf::from(".zephyrd-rs");
    let mut verify = false;
    let mut trusted = false;
    let mut batch_size = DEFAULT_BATCH_SIZE;
    let mut fixed_difficulty = None;
    let mut allow_untrusted_no_pow = false;

    let mut args = args;
    while let Some(argument) = args.next() {
        let (flag, inline) = match argument.split_once('=') {
            Some((flag, value)) => (flag.to_owned(), Some(value.to_owned())),
            None => (argument, None),
        };
        let mut value = || -> Result<String, String> {
            inline
                .clone()
                .or_else(|| args.next())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--input" => input = Some(PathBuf::from(value()?)),
            "--network" => {
                let text = value()?;
                network = Network::parse(&text).ok_or_else(|| format!("unknown network {text}"))?;
            }
            "--data-dir" => data_dir = PathBuf::from(value()?),
            "--verify" => verify = true,
            "--trusted-import" => trusted = true,
            "--batch-size" => {
                let text = value()?;
                batch_size = text
                    .parse()
                    .ok()
                    .filter(|size| *size > 0)
                    .ok_or_else(|| format!("invalid batch size {text}"))?;
            }
            "--fixed-difficulty" => {
                let text = value()?;
                fixed_difficulty = Some(
                    text.parse()
                        .map_err(|_| format!("invalid fixed difficulty {text}"))?,
                );
            }
            "--allow-untrusted-no-pow" => allow_untrusted_no_pow = true,
            "--help" | "-h" => {
                print_import_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown import-raw flag {other}")),
        }
    }
    if verify && trusted {
        return Err("--verify and --trusted-import are mutually exclusive".to_owned());
    }
    Ok(ImportCli {
        input: input.ok_or_else(|| "import-raw needs --input <blockchain.raw>".to_owned())?,
        network,
        data_dir,
        mode: if trusted {
            ImportMode::Trusted
        } else {
            ImportMode::Verify
        },
        batch_size,
        fixed_difficulty,
        allow_untrusted_no_pow,
    })
}

fn print_import_help() {
    println!(
        "zephyrd-rs {} import-raw\n\
         \n\
         Import a blockchain.raw written by zephyr-blockchain-export into chain.redb.\n\
         A rerun resumes after the last stored block.\n\
         \n\
         Usage: zephyrd-rs import-raw --input <path> [options]\n\
         \n\
         Options:\n\
         \x20 --input <path>                                 blockchain.raw to import\n\
         \x20 --network <mainnet|testnet|stagenet|fakechain>  Network of the file [mainnet]\n\
         \x20 --data-dir <path>                              Chain database directory [.zephyrd-rs]\n\
         \x20 --verify                                       Full consensus and PoW validation [default]\n\
         \x20 --trusted-import                               Skip PoW and RingCT signatures (own export only)\n\
         \x20 --batch-size <n>                               Blocks per durable commit [{DEFAULT_BATCH_SIZE}]\n\
         \x20 --fixed-difficulty <n>                         Fixed difficulty, test networks only\n\
         \x20 --allow-untrusted-no-pow                       Verify a mainnet file in a build without RandomX\n\
         \x20 --help                                         Print this help",
        env!("CARGO_PKG_VERSION")
    );
}

/// Refuse option combinations that are only safe on test networks, and
/// fail closed on mainnet when `randomx` (whether this build verifies
/// RandomX proof of work) is false.
fn check_policy(options: &Options, randomx: bool) -> Result<(), String> {
    if options.fixed_difficulty.is_some() && options.network == Network::Mainnet {
        return Err(
            "--fixed-difficulty is only allowed on testnet, stagenet, or fakechain".to_owned(),
        );
    }
    if options.network == Network::Mainnet && !randomx && !options.allow_untrusted_no_pow {
        return Err(NO_POW_MAINNET_REFUSAL.to_owned());
    }
    Ok(())
}

/// The hardcoded checkpoints of `network`, plus `checkpoints.json` from the
/// data directory on mainnet, like the C++ daemon.
fn load_checkpoints(network: Network, data_dir: &std::path::Path) -> Result<Checkpoints, String> {
    let checkpoints = Checkpoints::load(network, data_dir).map_err(|error| error.to_string())?;
    match checkpoints.max_height() {
        Some(height) => eprintln!(
            "zephyrd-rs: {} checkpoints enforced, highest at height {height}",
            checkpoints.len()
        ),
        None => eprintln!("zephyrd-rs: no checkpoints configured for {network}"),
    }
    Ok(checkpoints)
}

/// The upstream mainnet oracle key is RSA-512. It stays pinned for
/// consensus parity with the C++ reference (finding `Z1`, reported
/// upstream), but operators should know its strength.
fn warn_mainnet_oracle_key(network: Network) {
    if network == Network::Mainnet {
        eprintln!(
            "zephyrd-rs: WARNING: the upstream Zephyr mainnet oracle public key is RSA-512, \
             which is factorable with modest resources; pricing record signatures are only as \
             strong as that key. It is kept unchanged for consensus parity with the C++ node."
        );
    }
}

/// The proof of work backend chosen for this build and these options.
struct PowSelection {
    /// Backend installed into every `LevinClient`.
    backend: Option<SharedPowVerifier>,
    /// Whether real proof of work is verified, which makes `get_info`
    /// report `untrusted: false`.
    real: bool,
    /// Human readable description for the startup log.
    summary: &'static str,
}

impl PowSelection {
    fn describe(&self) -> String {
        if self.real {
            format!("proof of work: {}", self.summary)
        } else {
            format!(
                "WARNING: {}. Synced blocks are checked for consensus rules only, and get_info \
                 reports untrusted: true.",
                self.summary
            )
        }
    }
}

/// Pick the proof of work backend.
///
/// A `randomx` build verifies RandomX against the retargeted difficulty, or
/// against a fixed difficulty above one. A fixed difficulty of one (every
/// hash passes) uses the structural `FixedDifficultyVerifier` in any
/// `pow-verify` build. Everything else verifies nothing and says so.
fn select_pow(store: &Arc<NodeStore>, fixed_difficulty: Option<u64>) -> PowSelection {
    let _ = store;
    if cfg!(feature = "pow-verify") && fixed_difficulty == Some(1) {
        return PowSelection {
            backend: Some(Arc::new(zephyr_node::FixedDifficultyVerifier)),
            real: false,
            summary: "proof of work is NOT verified: fixed difficulty one accepts every hash \
                      (FixedDifficultyVerifier)",
        };
    }
    #[cfg(feature = "randomx")]
    {
        let verifier = zephyr_node::pow::store_verifier(Arc::clone(store));
        PowSelection {
            backend: Some(Arc::new(verifier)),
            real: true,
            summary: "RandomX light mode verification of every synced block and every \
                      reorganisation candidate (zephyr-pow)",
        }
    }
    #[cfg(not(feature = "randomx"))]
    {
        PowSelection {
            backend: None,
            real: false,
            summary: if cfg!(feature = "pow-verify") {
                "proof of work is NOT verified: this pow-verify build has no RandomX backend, \
                 so every synced block is refused (rebuild with --features randomx)"
            } else {
                "proof of work is NOT verified by this build (rebuild with --features randomx)"
            },
        }
    }
}

fn sync_peer(
    store: &NodeStore,
    network: Network,
    address: &str,
    fixed_difficulty: Option<u64>,
    pow: Option<SharedPowVerifier>,
    checkpoints: &Checkpoints,
) -> Result<SyncReport, String> {
    let local = ChainState::from_store(store).map_err(|error| error.to_string())?;
    let mut client = LevinClient::connect(address, network, local, DEFAULT_P2P_TIMEOUT)
        .map_err(|error| format!("cannot connect to exclusive node {address}: {error}"))?
        .with_fixed_difficulty(fixed_difficulty)
        .with_checkpoints(checkpoints.clone());
    if let Some(pow) = pow {
        client = client.with_pow(pow);
    }
    let peer = client.peer().clone();
    eprintln!(
        "zephyrd-rs: handshake with {address} ok, peer id {:016x}, height {}, top {}",
        peer.peer_id,
        peer.payload.current_height,
        zephyr_node::to_hex(&peer.payload.top_id)
    );
    let report = client
        .sync(store, usize::MAX)
        .map_err(|error| format!("sync with exclusive node {address} failed: {error}"))?;
    eprintln!(
        "zephyrd-rs: sync with {address}: peer height {}, common ancestor {}, {} blocks \
         committed, {} popped",
        report.peer_height, report.start_height, report.blocks_committed, report.blocks_popped
    );
    let pong = client
        .ping()
        .map_err(|error| format!("ping with exclusive node {address} failed: {error}"))?;
    if pong.status != "OK" {
        return Err(format!(
            "exclusive node {address} answered ping with {}",
            pong.status
        ));
    }
    Ok(report)
}

fn parse_options(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut network = Network::Mainnet;
    let mut data_dir = PathBuf::from(".zephyrd-rs");
    let mut exclusive_nodes = Vec::new();
    let mut rpc_bind_ip: IpAddr = "127.0.0.1"
        .parse()
        .map_err(|_| "invalid default RPC bind address".to_owned())?;
    let mut rpc_bind_port = 0_u16;
    let mut fixed_difficulty = None;
    let mut allow_untrusted_no_pow = false;

    let mut args = args;
    while let Some(argument) = args.next() {
        let (flag, inline) = match argument.split_once('=') {
            Some((flag, value)) => (flag.to_owned(), Some(value.to_owned())),
            None => (argument, None),
        };
        let mut value = || -> Result<String, String> {
            inline
                .clone()
                .or_else(|| args.next())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--network" => {
                let text = value()?;
                network = Network::parse(&text).ok_or_else(|| format!("unknown network {text}"))?;
                if rpc_bind_port == 0 {
                    rpc_bind_port = network.config().rpc_port;
                }
            }
            "--data-dir" => data_dir = PathBuf::from(value()?),
            "--add-exclusive-node" => exclusive_nodes.push(value()?),
            "--rpc-bind-ip" => {
                let text = value()?;
                rpc_bind_ip = text
                    .parse()
                    .map_err(|_| format!("invalid RPC bind address {text}"))?;
            }
            "--rpc-bind-port" => {
                let text = value()?;
                rpc_bind_port = text
                    .parse()
                    .map_err(|_| format!("invalid RPC port {text}"))?;
            }
            "--fixed-difficulty" => {
                let text = value()?;
                fixed_difficulty = Some(
                    text.parse()
                        .map_err(|_| format!("invalid fixed difficulty {text}"))?,
                );
            }
            "--allow-untrusted-no-pow" => allow_untrusted_no_pow = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }

    if rpc_bind_port == 0 {
        rpc_bind_port = network.config().rpc_port;
    }

    Ok(Options {
        network,
        data_dir,
        exclusive_nodes,
        rpc_bind_ip,
        rpc_bind_port,
        fixed_difficulty,
        allow_untrusted_no_pow,
    })
}

fn print_help() {
    println!(
        "zephyrd-rs {}\n\
         \n\
         Usage: zephyrd-rs [options]\n\
         \x20      zephyrd-rs import-raw --input <blockchain.raw> [options]\n\
         \n\
         Options:\n\
         \x20 --network <mainnet|testnet|stagenet|fakechain>  Network to run [mainnet]\n\
         \x20 --data-dir <path>                              Chain database directory [.zephyrd-rs]\n\
         \x20 --add-exclusive-node <host:port>               Shadow sync peer, repeatable\n\
         \x20 --rpc-bind-ip <ip>                             Restricted RPC bind address [127.0.0.1]\n\
         \x20 --rpc-bind-port <port>                         Restricted RPC bind port [network default]\n\
         \x20 --fixed-difficulty <n>                         Fixed difficulty, test networks only\n\
         \x20 --allow-untrusted-no-pow                       Run mainnet in a build without RandomX\n\
         \x20 --help                                         Print this help",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(args: &[&str]) -> Result<Options, String> {
        parse_options(args.iter().map(|arg| (*arg).to_owned()))
    }

    /// `ZR-25`: `--fixed-difficulty` (and with it the runtime hard fork
    /// override) is refused on mainnet and accepted on test networks.
    #[test]
    fn zr_25_fixed_difficulty_is_refused_on_mainnet() {
        let mainnet = options(&["--fixed-difficulty", "1"]).unwrap();
        assert!(check_policy(&mainnet, true).is_err());
        for network in ["testnet", "stagenet", "fakechain"] {
            let test = options(&["--network", network, "--fixed-difficulty", "1"]).unwrap();
            assert!(check_policy(&test, true).is_ok(), "{network}");
            assert!(check_policy(&test, false).is_ok(), "{network}");
        }
        assert!(check_policy(&options(&[]).unwrap(), true).is_ok());
    }

    /// `Z2`: a build without RandomX fails closed on mainnet unless the
    /// operator passes `--allow-untrusted-no-pow`; test networks and
    /// RandomX builds are unaffected.
    #[test]
    fn z2_mainnet_without_randomx_requires_explicit_opt_in() {
        let mainnet = options(&["--network", "mainnet"]).unwrap();
        let refusal = check_policy(&mainnet, false).unwrap_err();
        assert!(refusal.contains("--allow-untrusted-no-pow"), "{refusal}");
        assert!(check_policy(&mainnet, true).is_ok());
        let opted_in = options(&["--allow-untrusted-no-pow"]).unwrap();
        assert!(opted_in.allow_untrusted_no_pow);
        assert!(check_policy(&opted_in, false).is_ok());
        for network in ["testnet", "stagenet", "fakechain"] {
            let test = options(&["--network", network]).unwrap();
            assert!(check_policy(&test, false).is_ok(), "{network}");
        }

        let import = import_options(&["--input", "x.raw"]).unwrap();
        assert!(check_import_policy(&import, false).is_err());
        assert!(check_import_policy(&import, true).is_ok());
        let trusted = import_options(&["--input", "x.raw", "--trusted-import"]).unwrap();
        assert!(check_import_policy(&trusted, false).is_ok());
        let opted_in = import_options(&["--input", "x.raw", "--allow-untrusted-no-pow"]).unwrap();
        assert!(check_import_policy(&opted_in, false).is_ok());
    }

    /// `Z2`: this very binary, built with `--no-default-features`, refuses
    /// to start on mainnet before it touches the data directory.
    #[cfg(not(feature = "randomx"))]
    #[test]
    fn z2_no_default_features_build_refuses_mainnet() {
        let mainnet = options(&["--network", "mainnet"]).unwrap();
        let refusal = check_policy(&mainnet, cfg!(feature = "randomx")).unwrap_err();
        assert!(refusal.contains("--allow-untrusted-no-pow"), "{refusal}");
    }

    /// `Z2`: the default build carries RandomX and runs mainnet.
    #[cfg(feature = "randomx")]
    #[test]
    fn z2_default_build_verifies_randomx_on_mainnet() {
        let mainnet = options(&["--network", "mainnet"]).unwrap();
        assert!(check_policy(&mainnet, cfg!(feature = "randomx")).is_ok());
    }

    fn import_options(args: &[&str]) -> Result<ImportCli, String> {
        parse_import_options(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn import_raw_flags_parse_with_safe_defaults() {
        let cli = import_options(&["--input", "chain.raw"]).unwrap();
        assert_eq!(cli.input, PathBuf::from("chain.raw"));
        assert_eq!(cli.network, Network::Mainnet);
        assert_eq!(cli.mode, ImportMode::Verify);
        assert_eq!(cli.batch_size, DEFAULT_BATCH_SIZE);
        let cli = import_options(&[
            "--input=x.raw",
            "--network",
            "testnet",
            "--data-dir",
            "d",
            "--trusted-import",
            "--batch-size",
            "64",
        ])
        .unwrap();
        assert_eq!(cli.network, Network::Testnet);
        assert_eq!(cli.mode, ImportMode::Trusted);
        assert_eq!(cli.batch_size, 64);
        assert_eq!(cli.data_dir, PathBuf::from("d"));
        assert!(import_options(&[]).is_err());
        assert!(import_options(&["--input", "x", "--verify", "--trusted-import"]).is_err());
        assert!(import_options(&["--input", "x", "--batch-size", "0"]).is_err());
        assert!(import_options(&["--input", "x", "--bogus"]).is_err());
    }

    /// `get_info` reports `untrusted: false` only when real proof of work is
    /// verified: a `randomx` build without a fixed difficulty (or with one
    /// above one). Fixed difficulty one never counts as verified.
    #[test]
    fn pow_selection_matches_the_build() {
        let store = Arc::new(NodeStore::in_memory().unwrap());
        let retarget = select_pow(&store, None);
        assert_eq!(retarget.real, cfg!(feature = "randomx"));
        assert_eq!(retarget.backend.is_some(), cfg!(feature = "randomx"));
        let fixed_one = select_pow(&store, Some(1));
        assert!(!fixed_one.real);
        assert_eq!(fixed_one.backend.is_some(), cfg!(feature = "pow-verify"));
        let fixed_many = select_pow(&store, Some(50));
        assert_eq!(fixed_many.real, cfg!(feature = "randomx"));
    }
}
