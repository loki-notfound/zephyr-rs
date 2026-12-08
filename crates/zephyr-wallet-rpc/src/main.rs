//! `zephyr-wallet-rpc` binary.
//!
//! Flags follow the C++ binary where they exist: `--rpc-bind-ip`,
//! `--rpc-bind-port`, `--rpc-login user:pass`, `--disable-rpc-login`,
//! `--restricted-rpc`, `--daemon-address`, `--wallet-file`, `--testnet`,
//! `--stagenet`. Keys are read from `--keys-file` (JSON with
//! `spend_secret_key` and `view_secret_key` hex fields, owner-only
//! permissions required) or from `ZEPHYR_WALLET_SPEND_KEY` and
//! `ZEPHYR_WALLET_VIEW_KEY`. Secrets are never printed.
#![forbid(unsafe_code)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zephyr_crypto::{from_hex, SecretKey};
use zephyr_http::digest::{Credentials, DigestAuth};
use zephyr_http::ServerConfig;
use zephyr_primitives::Network;
use zephyr_wallet_rpc::daemon::DaemonClient;
use zephyr_wallet_rpc::rpc::{handle, RpcState};
use zephyr_wallet_rpc::wallet::{keys_from_secrets, WalletService};

struct Options {
    bind_ip: String,
    bind_port: u16,
    login: Option<String>,
    disable_login: bool,
    restricted: bool,
    daemon: String,
    wallet_file: PathBuf,
    keys_file: Option<PathBuf>,
    network: Network,
    refresh_seconds: u64,
}

fn usage() -> ! {
    eprintln!(
        "usage: zephyr-wallet-rpc --wallet-file PATH --rpc-bind-port PORT [--rpc-bind-ip IP] \
         [--rpc-login USER:PASS | --disable-rpc-login] [--restricted-rpc] \
         [--daemon-address http://HOST:PORT] [--keys-file PATH] [--testnet|--stagenet] \
         [--refresh-interval SECONDS]"
    );
    std::process::exit(2)
}

fn parse_options() -> Options {
    let mut options = Options {
        bind_ip: "127.0.0.1".to_owned(),
        bind_port: 0,
        login: None,
        disable_login: false,
        restricted: false,
        daemon: "http://127.0.0.1:17767".to_owned(),
        wallet_file: PathBuf::new(),
        keys_file: None,
        network: Network::Mainnet,
        refresh_seconds: 20,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
            None => (arg.clone(), None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| args.next())
                .unwrap_or_else(|| usage())
        };
        match name.as_str() {
            "--rpc-bind-ip" => options.bind_ip = value(),
            "--rpc-bind-port" => options.bind_port = value().parse().unwrap_or_else(|_| usage()),
            "--rpc-login" => options.login = Some(value()),
            "--disable-rpc-login" => options.disable_login = true,
            "--restricted-rpc" => options.restricted = true,
            "--daemon-address" => {
                let address = value();
                options.daemon = if address.starts_with("http://") {
                    address
                } else {
                    format!("http://{address}")
                };
            }
            "--wallet-file" => options.wallet_file = PathBuf::from(value()),
            "--keys-file" => options.keys_file = Some(PathBuf::from(value())),
            "--testnet" => options.network = Network::Testnet,
            "--stagenet" => options.network = Network::Stagenet,
            "--refresh-interval" => {
                options.refresh_seconds = value().parse().unwrap_or_else(|_| usage())
            }
            "--help" | "-h" => usage(),
            _ => usage(),
        }
    }
    if options.bind_port == 0 || options.wallet_file.as_os_str().is_empty() {
        usage();
    }
    if options.login.is_none() && !options.disable_login {
        eprintln!("refusing to start without --rpc-login or --disable-rpc-login");
        std::process::exit(2);
    }
    options
}

fn secret_from_hex(text: &str) -> Option<SecretKey> {
    let bytes: [u8; 32] = from_hex(text.trim()).ok()?.try_into().ok()?;
    SecretKey::from_bytes(bytes).ok()
}

fn load_keys(options: &Options) -> Result<(SecretKey, SecretKey), String> {
    if let Some(path) = &options.keys_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|error| format!("keys file: {error}"))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err("keys file must not be readable by group or others".to_owned());
            }
        }
        let bytes = std::fs::read(path).map_err(|error| format!("keys file: {error}"))?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "keys file is not JSON".to_owned())?;
        let field = |name: &str| {
            value
                .get(name)
                .and_then(serde_json::Value::as_str)
                .and_then(secret_from_hex)
        };
        return match (field("spend_secret_key"), field("view_secret_key")) {
            (Some(spend), Some(view)) => Ok((spend, view)),
            _ => Err("keys file needs spend_secret_key and view_secret_key".to_owned()),
        };
    }
    let spend = std::env::var("ZEPHYR_WALLET_SPEND_KEY")
        .ok()
        .and_then(|text| secret_from_hex(&text));
    let view = std::env::var("ZEPHYR_WALLET_VIEW_KEY")
        .ok()
        .and_then(|text| secret_from_hex(&text));
    match (spend, view) {
        (Some(spend), Some(view)) => Ok((spend, view)),
        _ => Err("no wallet keys: pass --keys-file or set ZEPHYR_WALLET_SPEND_KEY and ZEPHYR_WALLET_VIEW_KEY".to_owned()),
    }
}

fn main() {
    let options = parse_options();
    let (spend, view) = load_keys(&options).unwrap_or_else(|message| {
        eprintln!("{message}");
        std::process::exit(1)
    });
    let daemon =
        DaemonClient::new(&options.daemon, Duration::from_secs(180)).unwrap_or_else(|error| {
            eprintln!("{error}");
            std::process::exit(1)
        });
    let keys = keys_from_secrets(options.network, spend, view);
    let mut wallet = WalletService::open(keys, options.wallet_file.clone(), Box::new(daemon))
        .unwrap_or_else(|error| {
            eprintln!("failed to open wallet: {}", error.message);
            std::process::exit(1)
        });
    wallet.restricted = options.restricted;
    let auth = options
        .login
        .as_deref()
        .map(|login| Credentials::parse(login).unwrap_or_else(|| usage()))
        .map(DigestAuth::new);
    let state = Arc::new(RpcState {
        wallet: Mutex::new(Some(wallet)),
        auth,
    });

    // Background refresh, as the C++ server does every 20 seconds.
    let refresher = Arc::clone(&state);
    let interval = Duration::from_secs(options.refresh_seconds.max(1));
    std::thread::spawn(move || loop {
        if let Ok(mut guard) = refresher.wallet.lock() {
            if let Some(wallet) = guard.as_mut() {
                if let Err(error) = wallet.refresh(0) {
                    eprintln!("refresh failed: {}", error.message);
                }
            }
        }
        std::thread::sleep(interval);
    });

    let address = format!("{}:{}", options.bind_ip, options.bind_port);
    let listener = TcpListener::bind(&address).unwrap_or_else(|error| {
        eprintln!("bind {address}: {error}");
        std::process::exit(1)
    });
    eprintln!("zephyr-wallet-rpc listening on {address}");
    let shutdown = AtomicBool::new(false);
    let handler_state = Arc::clone(&state);
    zephyr_http::serve(
        &listener,
        &shutdown,
        ServerConfig::default(),
        Arc::new(move |request: &zephyr_http::HttpRequest| handle(&handler_state, request)),
    );
    let stored = state
        .wallet
        .lock()
        .map(|mut guard| guard.as_mut().map(WalletService::store));
    if let Ok(Some(Err(error))) = stored {
        eprintln!("failed to store wallet: {}", error.message);
    }
}
