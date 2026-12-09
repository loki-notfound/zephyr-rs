//! `zephyr-wallet-rpc` binary.
//!
//! Flags follow the C++ binary where they exist: `--rpc-bind-ip`,
//! `--rpc-bind-port`, `--rpc-login user:pass`, `--rpc-login-file PATH`,
//! `--disable-rpc-login`, `--confirm-external-bind`, `--restricted-rpc`,
//! `--daemon-address`, `--wallet-file`, `--password-file`, `--testnet`,
//! `--stagenet`.
//!
//! RPC login: `--rpc-login-file` (owner-only permissions required) or the
//! `ZEPHYR_RPC_LOGIN` environment variable keep the password out of the
//! process list (`ZEPHYR_WALLET_RPC_LOGIN` is still read as a legacy name).
//! `--rpc-login` on the command line still works but warns. `--rpc-bind-ip`
//! must be a literal IP address, as in C++; a non-loopback address requires
//! `--confirm-external-bind`. Host names such as `localhost` are refused, so
//! `/etc/hosts` can never turn a "loopback" bind into an external one.
//!
//! Encryption at rest (`Z3`): the wallet state file and the keys file are
//! sealed with Argon2id and XChaCha20-Poly1305 (`zephyr_wallet::vault`). The
//! password comes from `--password-file` (owner-only permissions required),
//! the `ZEPHYR_WALLET_PASSWORD` environment variable (removed from the
//! environment after reading), or a no-echo terminal prompt. There is no
//! command line password flag. A legacy plaintext wallet state file is
//! sealed on open. A plaintext keys file is refused unless
//! `--allow-plaintext-wallet` is given; `--encrypt-keys-file` seals it in
//! place (or seals the keys from `ZEPHYR_WALLET_SPEND_KEY` and
//! `ZEPHYR_WALLET_VIEW_KEY` into a new file) and exits.
//!
//! Keys files hold JSON with `spend_secret_key` and `view_secret_key` hex
//! fields. Secrets are never printed, and their buffers are wiped after
//! parsing.
//!
//! `SIGINT` and `SIGTERM` stop the server cleanly and store the wallet.
#![forbid(unsafe_code)]

use std::io::{IsTerminal, Read};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zephyr_crypto::{from_hex, to_hex, SecretKey};
use zephyr_http::digest::{Credentials, DigestAuth};
use zephyr_http::ServerConfig;
use zephyr_primitives::Network;
use zephyr_wallet::vault::{self, FilePurpose, KdfParams};
use zephyr_wallet_rpc::daemon::DaemonClient;
use zephyr_wallet_rpc::rpc::{handle, RpcState};
use zephyr_wallet_rpc::wallet::{keys_from_secrets, WalletService};
use zeroize::Zeroizing;

/// `ZEPHYR_RPC_LOGIN`: `user:password` for the RPC login.
const LOGIN_ENV: &str = "ZEPHYR_RPC_LOGIN";
/// Legacy name of [`LOGIN_ENV`], still honoured.
const LEGACY_LOGIN_ENV: &str = "ZEPHYR_WALLET_RPC_LOGIN";
/// `ZEPHYR_WALLET_PASSWORD`: the wallet encryption password.
const PASSWORD_ENV: &str = "ZEPHYR_WALLET_PASSWORD";
const SPEND_KEY_ENV: &str = "ZEPHYR_WALLET_SPEND_KEY";
const VIEW_KEY_ENV: &str = "ZEPHYR_WALLET_VIEW_KEY";
/// Environment variables holding secrets, removed once read so that no
/// child process or crash reporter inherits them.
const SECRET_ENVS: [&str; 5] = [
    LOGIN_ENV,
    LEGACY_LOGIN_ENV,
    PASSWORD_ENV,
    SPEND_KEY_ENV,
    VIEW_KEY_ENV,
];

struct Options {
    bind_ip: IpAddr,
    bind_port: u16,
    login: Option<Zeroizing<String>>,
    login_from_argv: bool,
    disable_login: bool,
    confirm_external_bind: bool,
    restricted: bool,
    daemon: String,
    wallet_file: PathBuf,
    keys_file: Option<PathBuf>,
    password_file: Option<PathBuf>,
    env_password: Option<Zeroizing<String>>,
    env_spend: Option<Zeroizing<String>>,
    env_view: Option<Zeroizing<String>>,
    allow_plaintext_wallet: bool,
    encrypt_keys_file: bool,
    network: Network,
    refresh_seconds: u64,
}

fn usage_text() -> String {
    format!(
        "usage: zephyr-wallet-rpc --wallet-file PATH --rpc-bind-port PORT [--rpc-bind-ip IP] \
         [--confirm-external-bind] [--rpc-login-file PATH | --rpc-login USER:PASS | \
         --disable-rpc-login] [--restricted-rpc] [--daemon-address http://HOST:PORT] \
         [--keys-file PATH] [--password-file PATH] [--allow-plaintext-wallet] \
         [--encrypt-keys-file] [--testnet|--stagenet] [--refresh-interval SECONDS]\n\
         The login may also be set with {LOGIN_ENV}=USER:PASS and the wallet password with \
         {PASSWORD_ENV}; without either a terminal prompt asks for the password."
    )
}

/// Parse a literal IP address, with optional IPv6 brackets. Host names are
/// refused: `localhost` would be resolved through `/etc/hosts`.
fn parse_bind_ip(text: &str) -> Result<IpAddr, String> {
    text.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .map_err(|_| format!("--rpc-bind-ip {text} is not a literal IP address"))
}

/// Parse the command line. `env` reads environment variables, so tests can
/// supply their own. Every error is a usage error (exit code 2).
fn parse_options(
    args: impl IntoIterator<Item = String>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Options, String> {
    let mut options = Options {
        bind_ip: IpAddr::from([127, 0, 0, 1]),
        bind_port: 0,
        login: None,
        login_from_argv: false,
        disable_login: false,
        confirm_external_bind: false,
        restricted: false,
        daemon: "http://127.0.0.1:17767".to_owned(),
        wallet_file: PathBuf::new(),
        keys_file: None,
        password_file: None,
        env_password: None,
        env_spend: None,
        env_view: None,
        allow_plaintext_wallet: false,
        encrypt_keys_file: false,
        network: Network::Mainnet,
        refresh_seconds: 20,
    };
    let mut login_file = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
            None => (arg.clone(), None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| args.next())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match name.as_str() {
            "--rpc-bind-ip" => options.bind_ip = parse_bind_ip(&value()?)?,
            "--rpc-bind-port" => {
                options.bind_port = value()?
                    .parse()
                    .map_err(|_| "invalid --rpc-bind-port".to_owned())?;
            }
            "--rpc-login" => {
                options.login = Some(Zeroizing::new(value()?));
                options.login_from_argv = true;
            }
            "--rpc-login-file" => login_file = Some(PathBuf::from(value()?)),
            "--disable-rpc-login" => options.disable_login = true,
            "--confirm-external-bind" => options.confirm_external_bind = true,
            "--restricted-rpc" => options.restricted = true,
            "--daemon-address" => {
                let address = value()?;
                options.daemon = if address.starts_with("http://") {
                    address
                } else {
                    format!("http://{address}")
                };
            }
            "--wallet-file" => options.wallet_file = PathBuf::from(value()?),
            "--keys-file" => options.keys_file = Some(PathBuf::from(value()?)),
            "--password-file" => options.password_file = Some(PathBuf::from(value()?)),
            "--allow-plaintext-wallet" => options.allow_plaintext_wallet = true,
            "--encrypt-keys-file" => options.encrypt_keys_file = true,
            "--testnet" => options.network = Network::Testnet,
            "--stagenet" => options.network = Network::Stagenet,
            "--refresh-interval" => {
                options.refresh_seconds = value()?
                    .parse()
                    .map_err(|_| "invalid --refresh-interval".to_owned())?;
            }
            _ => return Err(usage_text()),
        }
    }
    options.env_password = env(PASSWORD_ENV).map(Zeroizing::new);
    options.env_spend = env(SPEND_KEY_ENV).map(Zeroizing::new);
    options.env_view = env(VIEW_KEY_ENV).map(Zeroizing::new);
    if options.encrypt_keys_file {
        if options.keys_file.is_none() {
            return Err("--encrypt-keys-file needs --keys-file PATH".to_owned());
        }
        return Ok(options);
    }
    if options.bind_port == 0 || options.wallet_file.as_os_str().is_empty() {
        return Err(usage_text());
    }
    if options.login.is_some() && login_file.is_some() {
        return Err("use only one of --rpc-login and --rpc-login-file".to_owned());
    }
    if let Some(path) = &login_file {
        let text = read_private_file(path, "rpc login file")?;
        options.login = Some(Zeroizing::new(
            text.trim_end_matches(['\r', '\n']).to_owned(),
        ));
    }
    if options.login.is_none() {
        options.login = env(LOGIN_ENV)
            .or_else(|| env(LEGACY_LOGIN_ENV))
            .map(Zeroizing::new);
    }
    if options.login.is_some() && options.disable_login {
        return Err("--disable-rpc-login conflicts with a configured RPC login".to_owned());
    }
    if options.login.is_none() && !options.disable_login {
        return Err(format!(
            "refusing to start without --rpc-login-file, {LOGIN_ENV}, --rpc-login, or \
             --disable-rpc-login"
        ));
    }
    if !options.bind_ip.is_loopback() && !options.confirm_external_bind {
        return Err(format!(
            "--rpc-bind-ip {} is not a loopback address; pass --confirm-external-bind to expose \
             the wallet",
            options.bind_ip
        ));
    }
    Ok(options)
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

/// Where the wallet password comes from, in order: `--password-file`,
/// `ZEPHYR_WALLET_PASSWORD`, then a no-echo prompt when stdin is a terminal
/// and `prompt` allows it. `confirm` asks twice, for a new secret.
fn obtain_password(
    options: &Options,
    prompt: bool,
    confirm: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    let password = if let Some(path) = &options.password_file {
        let text = read_private_file(path, "password file")?;
        Some(Zeroizing::new(
            text.trim_end_matches(['\r', '\n']).to_owned(),
        ))
    } else if let Some(password) = &options.env_password {
        Some(password.clone())
    } else if prompt && std::io::stdin().is_terminal() {
        let first = Zeroizing::new(
            rpassword::prompt_password("Wallet password: ")
                .map_err(|error| format!("cannot read the password: {error}"))?,
        );
        if confirm {
            let second = Zeroizing::new(
                rpassword::prompt_password("Confirm wallet password: ")
                    .map_err(|error| format!("cannot read the password: {error}"))?,
            );
            if *first != *second {
                return Err("the passwords do not match".to_owned());
            }
        }
        Some(first)
    } else {
        None
    };
    if password
        .as_ref()
        .is_some_and(|password| password.is_empty())
    {
        return Err("the wallet password is empty".to_owned());
    }
    Ok(password)
}

fn no_password_error() -> String {
    format!(
        "no wallet password: pass --password-file PATH, set {PASSWORD_ENV}, or run on a \
         terminal to be prompted (--allow-plaintext-wallet keeps an unencrypted development \
         wallet)"
    )
}

fn secret_from_hex(text: &str) -> Option<SecretKey> {
    let decoded = Zeroizing::new(from_hex(text.trim()).ok()?);
    let bytes: [u8; 32] = decoded.as_slice().try_into().ok()?;
    SecretKey::from_bytes(bytes).ok()
}

/// Parse a plaintext keys JSON document.
fn parse_keys_json(text: &[u8]) -> Result<(SecretKey, SecretKey), String> {
    #[derive(serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
    struct KeysFile {
        #[serde(default)]
        spend_secret_key: String,
        #[serde(default)]
        view_secret_key: String,
    }
    let keys: KeysFile =
        serde_json::from_slice(text).map_err(|_| "keys file is not JSON".to_owned())?;
    match (
        secret_from_hex(&keys.spend_secret_key),
        secret_from_hex(&keys.view_secret_key),
    ) {
        (Some(spend), Some(view)) => Ok((spend, view)),
        _ => Err("keys file needs spend_secret_key and view_secret_key".to_owned()),
    }
}

fn keys_from_env(options: &Options) -> Option<(SecretKey, SecretKey)> {
    let spend = options
        .env_spend
        .as_deref()
        .and_then(|text| secret_from_hex(text))?;
    let view = options
        .env_view
        .as_deref()
        .and_then(|text| secret_from_hex(text))?;
    Some((spend, view))
}

fn load_keys(
    options: &Options,
    password: Option<&Zeroizing<String>>,
) -> Result<(SecretKey, SecretKey), String> {
    if let Some(path) = &options.keys_file {
        let text = read_private_file(path, "keys file")?;
        if vault::is_sealed(text.as_bytes()) {
            let password = password.ok_or_else(no_password_error)?;
            let (plaintext, _) = vault::unseal(
                text.as_bytes(),
                password.as_bytes(),
                FilePurpose::WalletKeys,
            )
            .map_err(|error| format!("keys file: {error}"))?;
            return parse_keys_json(&plaintext);
        }
        if !options.allow_plaintext_wallet {
            return Err(format!(
                "keys file {} is not encrypted; seal it with --encrypt-keys-file, or pass \
                 --allow-plaintext-wallet for a development wallet",
                path.display()
            ));
        }
        eprintln!("WARNING: keys file {} is not encrypted", path.display());
        return parse_keys_json(text.as_bytes());
    }
    keys_from_env(options).ok_or_else(|| {
        format!("no wallet keys: pass --keys-file or set {SPEND_KEY_ENV} and {VIEW_KEY_ENV}")
    })
}

/// `--encrypt-keys-file`: seal the plaintext keys file in place, or seal the
/// keys from the environment into a new file.
fn encrypt_keys_file(options: &Options, params: KdfParams) -> Result<PathBuf, String> {
    let path = options
        .keys_file
        .clone()
        .ok_or_else(|| "--encrypt-keys-file needs --keys-file PATH".to_owned())?;
    let plaintext = if path.exists() {
        let text = read_private_file(&path, "keys file")?;
        if vault::is_sealed(text.as_bytes()) {
            return Err(format!("keys file {} is already encrypted", path.display()));
        }
        parse_keys_json(text.as_bytes())?;
        Zeroizing::new(text.as_bytes().to_vec())
    } else {
        let (spend, view) = keys_from_env(options).ok_or_else(|| {
            format!(
                "keys file {} does not exist; set {SPEND_KEY_ENV} and {VIEW_KEY_ENV} to \
                 create it",
                path.display()
            )
        })?;
        let spend_hex = Zeroizing::new(to_hex(&spend.0));
        let view_hex = Zeroizing::new(to_hex(&view.0));
        Zeroizing::new(
            format!(
                r#"{{"spend_secret_key":"{}","view_secret_key":"{}"}}"#,
                spend_hex.as_str(),
                view_hex.as_str()
            )
            .into_bytes(),
        )
    };
    let password = obtain_password(options, true, true)?.ok_or_else(no_password_error)?;
    let sealed = vault::seal(
        &plaintext,
        password.as_bytes(),
        FilePurpose::WalletKeys,
        params,
    )
    .map_err(|error| format!("cannot encrypt the keys file: {error}"))?;
    zephyr_wallet::write_private_file(&path, &sealed)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    Ok(path)
}

fn main() {
    let parsed = parse_options(std::env::args().skip(1), |name| std::env::var(name).ok());
    // Edition 2021: `remove_var` is safe, and no other thread runs yet.
    for name in SECRET_ENVS {
        std::env::remove_var(name);
    }
    let options = parsed.unwrap_or_else(|message| {
        eprintln!("{message}");
        std::process::exit(2)
    });
    if options.encrypt_keys_file {
        match encrypt_keys_file(&options, KdfParams::DEFAULT) {
            Ok(path) => {
                eprintln!("keys file {} encrypted", path.display());
                return;
            }
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(1)
            }
        }
    }
    if options.login_from_argv {
        eprintln!(
            "WARNING: --rpc-login exposes the RPC password in the process list; prefer \
             --rpc-login-file or {LOGIN_ENV}"
        );
    }
    let new_wallet = !options.wallet_file.exists();
    let password = obtain_password(&options, !options.allow_plaintext_wallet, new_wallet)
        .unwrap_or_else(|message| {
            eprintln!("{message}");
            std::process::exit(1)
        });
    if password.is_none() && !options.allow_plaintext_wallet {
        eprintln!("{}", no_password_error());
        std::process::exit(1);
    }
    let (spend, view) = load_keys(&options, password.as_ref()).unwrap_or_else(|message| {
        eprintln!("{message}");
        std::process::exit(1)
    });
    let daemon =
        DaemonClient::new(&options.daemon, Duration::from_secs(180)).unwrap_or_else(|error| {
            eprintln!("{error}");
            std::process::exit(1)
        });
    let keys = keys_from_secrets(options.network, spend, view);
    let opened = match &password {
        Some(password) => WalletService::open_encrypted(
            keys,
            options.wallet_file.clone(),
            password.as_bytes(),
            Box::new(daemon),
        ),
        None => {
            eprintln!(
                "WARNING: --allow-plaintext-wallet: the wallet file {} is NOT encrypted",
                options.wallet_file.display()
            );
            WalletService::open_plaintext(keys, options.wallet_file.clone(), Box::new(daemon))
        }
    };
    drop(password);
    let mut wallet = opened.unwrap_or_else(|error| {
        eprintln!("failed to open wallet: {}", error.message);
        std::process::exit(1)
    });
    if wallet.migrated_from_plaintext() {
        if let Err(error) = wallet.store() {
            eprintln!(
                "failed to encrypt the plaintext wallet file: {}",
                error.message
            );
            std::process::exit(1);
        }
        eprintln!(
            "sealed the legacy plaintext wallet file {}",
            options.wallet_file.display()
        );
    }
    wallet.restricted = options.restricted;
    let auth = match options
        .login
        .as_deref()
        .map(|login| Credentials::parse(login))
    {
        None => None,
        Some(Some(credentials)) => Some(DigestAuth::new(credentials)),
        Some(None) => {
            eprintln!("the RPC login must be USER:PASS");
            std::process::exit(2)
        }
    };
    let state = Arc::new(RpcState {
        wallet: Mutex::new(Some(wallet)),
        auth,
        loopback_only: options.bind_ip.is_loopback(),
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

    let address = SocketAddr::new(options.bind_ip, options.bind_port);
    let listener = TcpListener::bind(address).unwrap_or_else(|error| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const FAST: KdfParams = KdfParams {
        memory_kib: 256,
        iterations: 1,
        parallelism: 1,
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "zephyr-wallet-rpc-main-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str, contents: &str, mode: u32) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, contents).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            #[cfg(not(unix))]
            let _ = mode;
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn parse(args: &[&str], env: &[(&str, &str)]) -> Result<Options, String> {
        let env: HashMap<String, String> = env
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        parse_options(args.iter().map(|arg| (*arg).to_owned()), move |name| {
            env.get(name).cloned()
        })
    }

    const BASE: [&str; 4] = ["--wallet-file", "w.json", "--rpc-bind-port", "18083"];

    fn with_base<'a>(extra: &[&'a str]) -> Vec<&'a str> {
        BASE.iter().copied().chain(extra.iter().copied()).collect()
    }

    fn login_of(options: &Options) -> Option<&str> {
        options.login.as_deref().map(String::as_str)
    }

    /// `Z5`: `--rpc-login-file` reads an owner-only file and trims the line
    /// ending; a group or world readable file is refused.
    #[test]
    fn z5_rpc_login_file_is_parsed_and_must_be_private() {
        let scratch = Scratch::new("login");
        let private = scratch.file("login", "alice:s3cret\r\n", 0o600);
        let private_path = private.to_str().unwrap();
        let options = parse(&with_base(&["--rpc-login-file", private_path]), &[]).unwrap();
        assert_eq!(login_of(&options), Some("alice:s3cret"));
        assert!(!options.login_from_argv);
        #[cfg(unix)]
        {
            let loose = scratch.file("loose", "alice:s3cret", 0o640);
            let error = parse(
                &with_base(&["--rpc-login-file", loose.to_str().unwrap()]),
                &[],
            )
            .err();
            assert!(error.unwrap().contains("must not be readable"));
        }
        let both = parse(
            &with_base(&["--rpc-login-file", private_path, "--rpc-login", "a:b"]),
            &[],
        );
        assert!(both.is_err());
        let argv = parse(&with_base(&["--rpc-login", "a:b"]), &[]).unwrap();
        assert!(argv.login_from_argv);
    }

    /// `Z5`: `ZEPHYR_RPC_LOGIN` (or the legacy name) supplies the login when
    /// no file or flag does; a file wins over the environment.
    #[test]
    fn z5_rpc_login_environment_variable() {
        let options = parse(&BASE, &[(LOGIN_ENV, "bob:pw")]).unwrap();
        assert_eq!(login_of(&options), Some("bob:pw"));
        let legacy = parse(&BASE, &[(LEGACY_LOGIN_ENV, "old:pw")]).unwrap();
        assert_eq!(login_of(&legacy), Some("old:pw"));
        let both = parse(
            &BASE,
            &[(LOGIN_ENV, "new:pw"), (LEGACY_LOGIN_ENV, "old:pw")],
        )
        .unwrap();
        assert_eq!(login_of(&both), Some("new:pw"));
        let scratch = Scratch::new("login-env");
        let file = scratch.file("login", "file:pw", 0o600);
        let options = parse(
            &with_base(&["--rpc-login-file", file.to_str().unwrap()]),
            &[(LOGIN_ENV, "env:pw")],
        )
        .unwrap();
        assert_eq!(login_of(&options), Some("file:pw"));
        assert!(
            parse(&BASE, &[]).is_err(),
            "no login and no --disable-rpc-login"
        );
    }

    /// `Z5`: the bind address must be a literal IP. `localhost` is refused
    /// instead of trusted through `/etc/hosts`; only literal loopback
    /// addresses skip `--confirm-external-bind`.
    #[test]
    fn z5_loopback_check_uses_literal_addresses_only() {
        let login = [(LOGIN_ENV, "u:p")];
        for ip in ["127.0.0.1", "::1", "[::1]", "127.1.2.3"] {
            let options = parse(&with_base(&["--rpc-bind-ip", ip]), &login).unwrap();
            assert!(options.bind_ip.is_loopback(), "{ip}");
        }
        for name in ["localhost", "LOCALHOST", "wallet.local", ""] {
            let error = parse(&with_base(&["--rpc-bind-ip", name]), &login).err();
            assert!(error.unwrap().contains("literal IP"), "{name}");
        }
        for ip in ["0.0.0.0", "10.0.0.7", "::"] {
            let error = parse(&with_base(&["--rpc-bind-ip", ip]), &login).err();
            assert!(error.unwrap().contains("--confirm-external-bind"), "{ip}");
            let confirmed = parse(
                &with_base(&["--rpc-bind-ip", ip, "--confirm-external-bind"]),
                &login,
            )
            .unwrap();
            assert!(!confirmed.bind_ip.is_loopback());
        }
    }

    fn keys_json() -> String {
        let spend = format!("{}{}", "11".repeat(31), "00");
        let view = format!("{}{}", "22".repeat(31), "00");
        format!(r#"{{"spend_secret_key":"{spend}","view_secret_key":"{view}"}}"#)
    }

    fn args_for(keys: &Path, password: &Path, extra: &[&str]) -> Vec<String> {
        let mut args: Vec<String> = BASE.iter().map(|arg| (*arg).to_owned()).collect();
        args.extend([
            "--keys-file".to_owned(),
            keys.display().to_string(),
            "--password-file".to_owned(),
            password.display().to_string(),
        ]);
        args.extend(extra.iter().map(|arg| (*arg).to_owned()));
        args
    }

    fn refs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    /// `Z3`: an encrypted keys file opens with the password from
    /// `--password-file`; a plaintext keys file is refused unless
    /// `--allow-plaintext-wallet` is given; a loose or empty password file
    /// is refused.
    #[test]
    fn z3_keys_file_must_be_encrypted_by_default() {
        let scratch = Scratch::new("keys");
        let login = [(LOGIN_ENV, "u:p")];
        let plain = scratch.file("plain.json", &keys_json(), 0o600);
        let password = scratch.file("password", "pa55\n", 0o600);

        let options = parse(&refs(&args_for(&plain, &password, &[])), &login).unwrap();
        let secret = obtain_password(&options, false, false).unwrap();
        assert_eq!(secret.as_deref().map(String::as_str), Some("pa55"));
        let refusal = load_keys(&options, secret.as_ref()).unwrap_err();
        assert!(refusal.contains("--encrypt-keys-file"), "{refusal}");
        let allowed = parse(
            &refs(&args_for(&plain, &password, &["--allow-plaintext-wallet"])),
            &login,
        )
        .unwrap();
        assert!(load_keys(&allowed, None).is_ok());

        let sealed_path = scratch.0.join("sealed.json");
        let sealed = vault::seal(
            keys_json().as_bytes(),
            b"pa55",
            FilePurpose::WalletKeys,
            FAST,
        )
        .unwrap();
        zephyr_wallet::write_private_file(&sealed_path, &sealed).unwrap();
        let options = parse(&refs(&args_for(&sealed_path, &password, &[])), &login).unwrap();
        let secret = obtain_password(&options, false, false).unwrap();
        let (spend, _) = load_keys(&options, secret.as_ref()).unwrap();
        assert_eq!(spend.0[0], 0x11);
        let wrong = Zeroizing::new("nope".to_owned());
        assert!(load_keys(&options, Some(&wrong)).is_err());
        assert!(load_keys(&options, None).is_err());

        #[cfg(unix)]
        {
            let loose = scratch.file("loose-password", "pa55", 0o644);
            let options = parse(&refs(&args_for(&sealed_path, &loose, &[])), &login).unwrap();
            let error = obtain_password(&options, false, false).unwrap_err();
            assert!(error.contains("must not be readable"), "{error}");
        }
        let empty = scratch.file("empty-password", "\n", 0o600);
        let options = parse(&refs(&args_for(&sealed_path, &empty, &[])), &login).unwrap();
        assert!(obtain_password(&options, false, false).is_err());
    }

    /// `Z3`: `--encrypt-keys-file` seals a plaintext keys file in place
    /// (the secret disappears from disk) and refuses to seal twice; with no
    /// file it seals the keys from the environment.
    #[test]
    fn z3_encrypt_keys_file_seals_in_place() {
        let scratch = Scratch::new("encrypt");
        let plain = scratch.file("keys.json", &keys_json(), 0o600);
        let keys = plain.display().to_string();
        let options = parse(
            &["--encrypt-keys-file", "--keys-file", &keys],
            &[(PASSWORD_ENV, "pw")],
        )
        .unwrap();
        encrypt_keys_file(&options, FAST).unwrap();
        let on_disk = std::fs::read_to_string(&plain).unwrap();
        assert!(vault::is_sealed(on_disk.as_bytes()));
        assert!(!on_disk.contains(&"11".repeat(31)));
        assert!(encrypt_keys_file(&options, FAST).is_err());

        let fresh = scratch.0.join("fresh.json").display().to_string();
        let spend = format!("{}{}", "11".repeat(31), "00");
        let view = format!("{}{}", "22".repeat(31), "00");
        let options = parse(
            &["--encrypt-keys-file", "--keys-file", &fresh],
            &[
                (PASSWORD_ENV, "pw"),
                (SPEND_KEY_ENV, &spend),
                (VIEW_KEY_ENV, &view),
            ],
        )
        .unwrap();
        encrypt_keys_file(&options, FAST).unwrap();
        let options = parse(
            &with_base(&["--keys-file", &fresh]),
            &[(PASSWORD_ENV, "pw"), (LOGIN_ENV, "u:p")],
        )
        .unwrap();
        let secret = obtain_password(&options, false, false).unwrap();
        let (_, view) = load_keys(&options, secret.as_ref()).unwrap();
        assert_eq!(view.0[0], 0x22);
    }
}
