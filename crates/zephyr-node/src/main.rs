//! `zephyrd-rs`, the Next Gen Zephyr node binary.
//!
//! The binary is intentionally small: it opens (or creates) a `redb` store,
//! seeds the network genesis block, serves the restricted JSON-RPC surface,
//! and, when one or more `--add-exclusive-node` peers are given, shadow syncs
//! against each peer on a background thread. A failed sync round is logged
//! and retried; it never takes the RPC server down (`ZR-13`).
//!
//! Proof of work is not verified unless the binary is built with the
//! `pow-verify` feature and a RandomX backend is installed. The binary says
//! so loudly at startup and `get_info` reports `untrusted: true`.
//!
//! ```text
//! zephyrd-rs --network mainnet --data-dir ./zephyr-data \
//!     --add-exclusive-node 127.0.0.1:17766 \
//!     --rpc-bind-ip 127.0.0.1 --rpc-bind-port 17767
//! ```
#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use zephyr_node::p2p::{ChainState, LevinClient, SyncReport};
use zephyr_node::rpc::RpcServer;
use zephyr_node::NodeStore;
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
}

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
    let options = parse_options(std::env::args().skip(1))?;
    check_policy(&options)?;
    std::fs::create_dir_all(&options.data_dir)
        .map_err(|error| format!("cannot create data directory: {error}"))?;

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
    let pow_verified = false;
    if !pow_verified {
        eprintln!(
            "zephyrd-rs: WARNING: proof of work is NOT verified by this build (no RandomX \
             backend is installed). Synced blocks are checked for consensus rules only, and \
             get_info reports untrusted: true."
        );
    }

    let store = Arc::new(store);
    if !options.exclusive_nodes.is_empty() {
        let sync_store = Arc::clone(&store);
        let network = options.network;
        let peers = options.exclusive_nodes.clone();
        let fixed_difficulty = options.fixed_difficulty;
        std::thread::spawn(move || loop {
            for address in &peers {
                match sync_peer(&sync_store, network, address, fixed_difficulty) {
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

/// Refuse option combinations that are only safe on test networks.
fn check_policy(options: &Options) -> Result<(), String> {
    if options.fixed_difficulty.is_some() && options.network == Network::Mainnet {
        return Err(
            "--fixed-difficulty is only allowed on testnet, stagenet, or fakechain".to_owned(),
        );
    }
    Ok(())
}

fn sync_peer(
    store: &NodeStore,
    network: Network,
    address: &str,
    fixed_difficulty: Option<u64>,
) -> Result<SyncReport, String> {
    let local = ChainState::from_store(store).map_err(|error| error.to_string())?;
    let mut client = LevinClient::connect(address, network, local, DEFAULT_P2P_TIMEOUT)
        .map_err(|error| format!("cannot connect to exclusive node {address}: {error}"))?
        .with_fixed_difficulty(fixed_difficulty);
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
    })
}

fn print_help() {
    println!(
        "zephyrd-rs {}\n\
         \n\
         Usage: zephyrd-rs [options]\n\
         \n\
         Options:\n\
         \x20 --network <mainnet|testnet|stagenet|fakechain>  Network to run [mainnet]\n\
         \x20 --data-dir <path>                              Chain database directory [.zephyrd-rs]\n\
         \x20 --add-exclusive-node <host:port>               Shadow sync peer, repeatable\n\
         \x20 --rpc-bind-ip <ip>                             Restricted RPC bind address [127.0.0.1]\n\
         \x20 --rpc-bind-port <port>                         Restricted RPC bind port [network default]\n\
         \x20 --fixed-difficulty <n>                         Fixed difficulty, test networks only\n\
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
        assert!(check_policy(&mainnet).is_err());
        for network in ["testnet", "stagenet", "fakechain"] {
            let test = options(&["--network", network, "--fixed-difficulty", "1"]).unwrap();
            assert!(check_policy(&test).is_ok(), "{network}");
        }
        assert!(check_policy(&options(&[]).unwrap()).is_ok());
    }
}
