//! Prompt 08a and round 2 (`Z3`, `Z5`) regressions for the
//! `zephyr-wallet-rpc` binary: signal driven shutdown with a durable,
//! encrypted wallet store, the RPC login file and environment variable, the
//! literal loopback check, and the external bind confirmation.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use zephyr_wallet::vault::{self, FilePurpose, KdfParams};

const BIN: &str = env!("CARGO_BIN_EXE_zephyr-wallet-rpc");
const PASSWORD: &str = "binary-test-password";
/// Secret environment variables the binary reads; cleared for every run so
/// the developer's own environment cannot leak into a test.
const SECRET_ENVS: [&str; 5] = [
    "ZEPHYR_RPC_LOGIN",
    "ZEPHYR_WALLET_RPC_LOGIN",
    "ZEPHYR_WALLET_PASSWORD",
    "ZEPHYR_WALLET_SPEND_KEY",
    "ZEPHYR_WALLET_VIEW_KEY",
];
/// Cheap key derivation for the sealed test keys file; the header records
/// the parameters, so the binary opens it quickly.
const FAST: KdfParams = KdfParams {
    memory_kib: 256,
    iterations: 1,
    parallelism: 1,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zephyr-wallet-rpc-bin-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn private_file(&self, name: &str, contents: &str, mode: u32) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn keys_json() -> String {
        let spend = format!("{}{}", "11".repeat(31), "00");
        let view = format!("{}{}", "22".repeat(31), "00");
        format!(r#"{{"spend_secret_key":"{spend}","view_secret_key":"{view}"}}"#)
    }

    fn plaintext_keys(&self) -> PathBuf {
        self.private_file("plain-keys.json", &Self::keys_json(), 0o600)
    }

    /// A keys file sealed with [`PASSWORD`].
    fn keys(&self) -> PathBuf {
        let path = self.0.join("keys.json");
        let sealed = vault::seal(
            Self::keys_json().as_bytes(),
            PASSWORD.as_bytes(),
            FilePurpose::WalletKeys,
            FAST,
        )
        .unwrap();
        zephyr_wallet::write_private_file(&path, &sealed).unwrap();
        path
    }

    fn password(&self) -> PathBuf {
        self.private_file("password", &format!("{PASSWORD}\n"), 0o600)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn base_args(scratch: &Scratch, port: u16) -> Vec<String> {
    vec![
        "--wallet-file".to_owned(),
        scratch.0.join("wallet.json").display().to_string(),
        "--keys-file".to_owned(),
        scratch.keys().display().to_string(),
        "--password-file".to_owned(),
        scratch.password().display().to_string(),
        "--rpc-bind-port".to_owned(),
        port.to_string(),
        "--daemon-address".to_owned(),
        "http://127.0.0.1:1".to_owned(),
        "--refresh-interval".to_owned(),
        "1".to_owned(),
    ]
}

fn command(args: &[String]) -> Command {
    let mut command = Command::new(BIN);
    command.args(args).stdin(Stdio::null());
    for name in SECRET_ENVS {
        command.env_remove(name);
    }
    command
}

/// Run to completion and return (exit code, stderr).
fn run(args: &[String]) -> (Option<i32>, String) {
    run_command(command(args))
}

fn run_command(mut command: Command) -> (Option<i32>, String) {
    let output = command.output().unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Start the server and wait for its listening line.
fn start(args: &[String]) -> Child {
    start_command(command(args))
}

fn start_command(mut command: Command) -> Child {
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.contains("listening on") {
                let _ = sender.send(());
            }
        }
    });
    receiver
        .recv_timeout(Duration::from_secs(30))
        .expect("server starts listening");
    child
}

fn wait(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let started = Instant::now();
    while started.elapsed() < limit {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn post(port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let body = r#"{"jsonrpc":"2.0","id":0,"method":"get_version"}"#;
    write!(
        stream,
        "POST /json_rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// `ZEPH-RS-14` / `ZR-19` / `ZEPH-RS-24` (P1): `SIGTERM` stops the server
/// cleanly and stores the wallet owner-only; the login read from
/// `--rpc-login-file` (kept out of the process list) enables Digest auth.
#[test]
fn zeph_rs_14_sigterm_stores_the_wallet_and_login_file_enables_auth() {
    let scratch = Scratch::new("sigterm");
    let port = free_port();
    let login = scratch.private_file("login", "rpcuser:rpcpass\n", 0o600);
    let mut args = base_args(&scratch, port);
    args.extend(["--rpc-login-file".to_owned(), login.display().to_string()]);
    let mut child = start(&args);

    let response = post(port);
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert!(response.contains("WWW-Authenticate: Digest"));

    let wallet = scratch.0.join("wallet.json");
    assert!(!wallet.exists(), "nothing stored before shutdown");
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = wait(&mut child, Duration::from_secs(20)).expect("server exits on SIGTERM");
    assert!(status.success(), "{status:?}");
    assert!(wallet.exists(), "wallet stored on shutdown");
    assert_eq!(mode(&wallet), 0o600);
    // `Z3`: the stored wallet is sealed, never plaintext JSON.
    let bytes = std::fs::read(&wallet).unwrap();
    assert!(vault::is_sealed(&bytes));
    vault::unseal(&bytes, PASSWORD.as_bytes(), FilePurpose::WalletState).unwrap();
    assert!(vault::unseal(&bytes, b"wrong", FilePurpose::WalletState).is_err());
}

/// `Z3`: without a password source the binary refuses to create a wallet,
/// and a plaintext keys file is refused unless `--allow-plaintext-wallet`
/// is given.
#[test]
fn z3_plaintext_wallets_need_an_explicit_opt_in() {
    let scratch = Scratch::new("plaintext");
    let port = free_port();
    let without_password: Vec<String> = base_args(&scratch, port)
        .into_iter()
        .scan(false, |skip, arg| {
            let keep = !*skip && arg != "--password-file";
            *skip = arg == "--password-file";
            Some(keep.then_some(arg))
        })
        .flatten()
        .chain(["--disable-rpc-login".to_owned()])
        .collect();
    let (code, stderr) = run(&without_password);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("no wallet password"), "{stderr}");
    assert!(!scratch.0.join("wallet.json").exists());

    let mut plaintext_keys = base_args(&scratch, port);
    let keys_at = plaintext_keys
        .iter()
        .position(|arg| arg == "--keys-file")
        .unwrap();
    plaintext_keys[keys_at + 1] = scratch.plaintext_keys().display().to_string();
    plaintext_keys.push("--disable-rpc-login".to_owned());
    let (code, stderr) = run(&plaintext_keys);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("--encrypt-keys-file"), "{stderr}");

    // The explicit development opt-in still starts.
    plaintext_keys.push("--allow-plaintext-wallet".to_owned());
    let mut child = start(&plaintext_keys);
    let _ = child.kill();
    let _ = child.wait();
}

/// `Z5`: `ZEPHYR_RPC_LOGIN` enables Digest auth without any argv secret, and
/// `localhost` is refused as a bind address instead of being resolved.
#[test]
fn z5_login_environment_and_literal_loopback_bind() {
    let scratch = Scratch::new("z5");
    let port = free_port();
    let mut command = command(&base_args(&scratch, port));
    command.env("ZEPHYR_RPC_LOGIN", "envuser:envpass");
    let mut child = start_command(command);
    let response = post(port);
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert!(response.contains("WWW-Authenticate: Digest"));
    let _ = child.kill();
    let _ = child.wait();

    let mut args = base_args(&scratch, free_port());
    args.extend([
        "--disable-rpc-login".to_owned(),
        "--rpc-bind-ip".to_owned(),
        "localhost".to_owned(),
    ]);
    let (code, stderr) = run(&args);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("literal IP"), "{stderr}");
}

/// `ZEPH-RS-15` / `ZR-20`: a non-loopback bind needs
/// `--confirm-external-bind`, as in C++.
#[test]
fn zr_20_external_bind_requires_confirmation() {
    let scratch = Scratch::new("bind");
    let mut args = base_args(&scratch, free_port());
    args.extend([
        "--disable-rpc-login".to_owned(),
        "--rpc-bind-ip".to_owned(),
        "0.0.0.0".to_owned(),
    ]);
    let (code, stderr) = run(&args);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("--confirm-external-bind"), "{stderr}");
}

/// `ZR-20`: a login file readable by others is refused, and two login
/// sources (or a login with `--disable-rpc-login`) are a usage error.
#[test]
fn zr_20_login_file_must_be_private_and_unambiguous() {
    let scratch = Scratch::new("login");
    let port = free_port();
    let loose = scratch.private_file("loose", "user:pass", 0o644);
    let mut args = base_args(&scratch, port);
    args.extend(["--rpc-login-file".to_owned(), loose.display().to_string()]);
    let (code, stderr) = run(&args);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("must not be readable"), "{stderr}");

    let private = scratch.private_file("private", "user:pass", 0o600);
    let mut both = base_args(&scratch, port);
    both.extend([
        "--rpc-login-file".to_owned(),
        private.display().to_string(),
        "--rpc-login".to_owned(),
        "user:pass".to_owned(),
    ]);
    assert_eq!(run(&both).0, Some(2));
    let mut conflicting = base_args(&scratch, port);
    conflicting.extend([
        "--rpc-login-file".to_owned(),
        private.display().to_string(),
        "--disable-rpc-login".to_owned(),
    ]);
    assert_eq!(run(&conflicting).0, Some(2));
}
