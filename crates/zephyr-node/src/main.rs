//! `zephyrd-rs`, the Next Gen Zephyr node binary.
//!
//! The binary is intentionally small: it opens (or creates) a `redb` store,
//! serves the restricted JSON-RPC surface, and, when one or more
//! `--add-exclusive-node` peers are given, shadow syncs against each peer
//! before serving.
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

use zephyr_node::p2p::{ChainState, LevinClient};
use zephyr_node::rpc::RpcServer;
use zephyr_node::NodeStore;
use zephyr_primitives::Network;

/// Default connection and read timeout for P2P peers.
const DEFAULT_P2P_TIMEOUT: Duration = Duration::from_secs(30);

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
    std::fs::create_dir_all(&options.data_dir)
        .map_err(|error| format!("cannot create data directory: {error}"))?;

    let store = NodeStore::open(options.data_dir.join("chain.redb"))
        .map_err(|error| format!("cannot open the chain store: {error}"))?;
    store
        .set_network(options.network)
        .map_err(|error| format!("cannot record the network: {error}"))?;

    if options.network == Network::Fakechain {
        eprintln!(
            "zephyrd-rs: fakechain reuses the mainnet network id and receives its hard fork \
             schedule at runtime"
        );
    }

    for address in &options.exclusive_nodes {
        sync_peer(&store, options.network, address, options.fixed_difficulty)?;
    }

    let address = SocketAddr::new(options.rpc_bind_ip, options.rpc_bind_port);
    let server = RpcServer::bind(
        address,
        Arc::new(store),
        options.network,
        options.fixed_difficulty,
    )
    .map_err(|error| format!("cannot bind the RPC server on {address}: {error}"))?;
    eprintln!(
        "zephyrd-rs: {} node serving restricted RPC on {}",
        options.network,
        server.local_addr()
    );
    server.run();
    Ok(())
}

fn sync_peer(
    store: &NodeStore,
    network: Network,
    address: &str,
    fixed_difficulty: Option<u64>,
) -> Result<(), String> {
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
        "zephyrd-rs: sync with {address}: peer height {}, common ancestor {}, {} blocks committed",
        report.peer_height, report.start_height, report.blocks_committed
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
    Ok(())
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
         \x20 --fixed-difficulty <n>                         Fixed difficulty for regtest style chains\n\
         \x20 --help                                         Print this help",
        env!("CARGO_PKG_VERSION")
    );
}
