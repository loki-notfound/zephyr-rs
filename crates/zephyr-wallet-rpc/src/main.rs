//! `zephyr-wallet-rpc` binary.
//!
//! Flags follow the C++ binary where they exist: `--rpc-bind-ip`,
//! `--rpc-bind-port`, `--rpc-login user:pass`, `--rpc-login-file PATH`,
//! `--disable-rpc-login`, `--confirm-external-bind`, `--restricted-rpc`,
//! `--daemon-address`, `--wallet-file`, `--testnet`, `--stagenet`.
//!
//! The RPC login can come from `--rpc-login-file` (owner-only permissions
//! required) or `ZEPHYR_WALLET_RPC_LOGIN`, which keep the password out of the
//! process list; `--rpc-login` on the command line still works. Binding to a
//! non-loopback address requires `--confirm-external-bind`, as in C++.
//!
//! Keys are read from `--keys-file` (JSON with `spend_secret_key` and
//! `view_secret_key` hex fields, owner-only permissions required) or from
//! `ZEPHYR_WALLET_SPEND_KEY` and `ZEPHYR_WALLET_VIEW_KEY`. Secrets are never
//! printed, and their buffers are wiped after parsing.
//!
//! `SIGINT` and `SIGTERM` stop the server cleanly and store the wallet.
#![forbid(unsafe_code)]

use std::io::Read;
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zephyr_crypto::{from_hex, SecretKey};
use zephyr_http::digest::{Credentials, DigestAuth};
use zephyr_http::ServerConfig;
use zephyr_primitives::Network;
use zephyr_wallet_rpc::daemon::DaemonClient;
use zephyr_wallet_rpc::rpc::{handle, RpcState};
use zephyr_wallet_rpc::wallet::{keys_from_secrets, WalletService};
use zeroize::Zeroizing;

/// `ZEPHYR_WALLET_RPC_LOGIN`: `user:password` for the RPC login.
const LOGIN_ENV: &str = "ZEPHYR_WALLET_RPC_LOGIN";

struct Options {
    bind_ip: String,
    bind_port: u16,
    login: Option<Zeroizing<String>>,
    login_file: Option<PathBuf>,
    disable_login: bool,
    confirm_external_bind: bool,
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
         [--confirm-external-bind] [--rpc-login-file PATH | --rpc-login USER:PASS | \
         --disable-rpc-login] [--restricted-rpc] [--daemon-address http://HOST:PORT] \
         [--keys-file PATH] [--testnet|--stagenet] [--refresh-interval SECONDS]\n\
         The login may also be set with {LOGIN_ENV}=USER:PASS."
    );
    std::process::exit(2)
}

fn parse_options() -> Options {
    let mut options = Options {
        bind_ip: "127.0.0.1".to_owned(),
        bind_port: 0,
        login: None,
        login_file: None,
        disable_login: false,
        confirm_external_bind: false,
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
            "--rpc-login" => options.login = Some(Zeroizing::new(value())),
            "--rpc-login-file" => options.login_file = Some(PathBuf::from(value())),
            "--disable-rpc-login" => options.disable_login = true,
            "--confirm-external-bind" => options.confirm_external_bind = true,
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
    if options.login.is_some() && options.login_file.is_some() {
        eprintln!("use only one of --rpc-login and --rpc-login-file");
        std::process::exit(2);
    }
    if let Some(path) = &options.login_file {
        match read_private_file(path, "rpc login file") {
            Ok(text) => {
                options.login = Some(Zeroizing::new(
                    text.trim_end_matches(['\r', '\n']).to_owned(),
                ));
            }
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(2);
            }
        }
    }
    if options.login.is_none() {
        options.login = std::env::var(LOGIN_ENV).ok().map(Zeroizing::new);
    }
    if options.login.is_some() && options.disable_login {
        eprintln!("--disable-rpc-login conflicts with a configured RPC login");
        std::process::exit(2);
    }
    if options.login.is_none() && !options.disable_login {
        eprintln!(
            "refusing to start without --rpc-login-file, --rpc-login, {LOGIN_ENV}, or --disable-rpc-login"
        );
        std::process::exit(2);
    }
    if !is_loopback_bind(&options.bind_ip) && !options.confirm_external_bind {
        eprintln!(
            "--rpc-bind-ip {} is not a loopback address; pass --confirm-external-bind to expose the wallet",
            options.bind_ip
        );
        std::process::exit(2);
    }
    options
}

/// True for `localhost` and loopback IP literals.
fn is_loopback_bind(ip: &str) -> bool {
    ip.eq_ignore_ascii_case("localhost")
        || ip
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Read a secrets file through one handle: the permission check and the read
/// apply to the same file, so it cannot be swapped in between.
fn read_private_file(path: &Path, what: &str) -> Result<Zeroizing<String>, String> {
    let mut file = std::fs::File::open(path).map_err(|error| format!("{what}: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file
            .metadata()
            .map_err(|error| format!("{what}: {error}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!("{what} must not be readable by group or others"));
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)
        .map_err(|error| format!("{what}: {error}"))?;
    Ok(text)
}

fn secret_from_hex(text: &str) -> Option<SecretKey> {
    let decoded = Zeroizing::new(from_hex(text.trim()).ok()?);
    let bytes: [u8; 32] = decoded.as_slice().try_into().ok()?;
    SecretKey::from_bytes(bytes).ok()
}

fn load_keys(options: &Options) -> Result<(SecretKey, SecretKey), String> {
    if let Some(path) = &options.keys_file {
        #[derive(serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
        struct KeysFile {
            #[serde(default)]
            spend_secret_key: String,
            #[serde(default)]
            view_secret_key: String,
        }
        let text = read_private_file(path, "keys file")?;
        let keys: KeysFile =
            serde_json::from_str(&text).map_err(|_| "keys file is not JSON".to_owned())?;
        return match (
            secret_from_hex(&keys.spend_secret_key),
            secret_from_hex(&keys.view_secret_key),
        ) {
            (Some(spend), Some(view)) => Ok((spend, view)),
            _ => Err("keys file needs spend_secret_key and view_secret_key".to_owned()),
        };
    }
    let spend = std::env::var("ZEPHYR_WALLET_SPEND_KEY")
        .ok()
        .map(Zeroizing::new)
        .and_then(|text| secret_from_hex(&text));
    let view = std::env::var("ZEPHYR_WALLET_VIEW_KEY")
        .ok()
        .map(Zeroizing::new)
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
        loopback_only: is_loopback_bind(&options.bind_ip),
    });

    // SIGINT and SIGTERM only set this flag; the accept loop and the
    // refresher observe it, and the wallet is stored on the way out.
    let shutdown = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(error) = signal_hook::flag::register(signal, Arc::clone(&shutdown)) {
            eprintln!("failed to install signal handler: {error}");
            std::process::exit(1);
        }
    }

    // Background refresh, as the C++ server does every 20 seconds.
    let refresher = Arc::clone(&state);
    let refresher_shutdown = Arc::clone(&shutdown);
    let interval = Duration::from_secs(options.refresh_seconds.max(1));
    let refresh_thread = std::thread::spawn(move || {
        while !refresher_shutdown.load(Ordering::Relaxed) {
            if let Ok(mut guard) = refresher.wallet.lock() {
                if let Some(wallet) = guard.as_mut() {
                    if let Err(error) = wallet.refresh(0) {
                        eprintln!("refresh failed: {}", error.message);
                    }
                }
            }
            let slept = Instant::now();
            while slept.elapsed() < interval && !refresher_shutdown.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    });

    let address = format!("{}:{}", options.bind_ip, options.bind_port);
    let listener = TcpListener::bind(&address).unwrap_or_else(|error| {
        eprintln!("bind {address}: {error}");
        std::process::exit(1)
    });
    eprintln!("zephyr-wallet-rpc listening on {address}");
    let handler_state = Arc::clone(&state);
    zephyr_http::serve(
        &listener,
        &shutdown,
        ServerConfig::default(),
        Arc::new(move |request: &zephyr_http::HttpRequest| handle(&handler_state, request)),
    );
    shutdown.store(true, Ordering::Relaxed);
    let _ = refresh_thread.join();
    eprintln!("zephyr-wallet-rpc shutting down, storing wallet");
    let stored = state
        .wallet
        .lock()
        .map(|mut guard| guard.as_mut().map(WalletService::store));
    if let Ok(Some(Err(error))) = stored {
        eprintln!("failed to store wallet: {}", error.message);
        std::process::exit(1);
    }
}
