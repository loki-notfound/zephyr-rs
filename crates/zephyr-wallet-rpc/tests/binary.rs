//! Prompt 08a regressions for the `zephyr-wallet-rpc` binary: signal driven
//! shutdown with a durable wallet store, the RPC login file, and the
//! external bind confirmation.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_zephyr-wallet-rpc");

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

    fn keys(&self) -> PathBuf {
        let spend = format!("{}{}", "11".repeat(31), "00");
        let view = format!("{}{}", "22".repeat(31), "00");
        self.private_file(
            "keys.json",
            &format!(r#"{{"spend_secret_key":"{spend}","view_secret_key":"{view}"}}"#),
            0o600,
        )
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
        "--rpc-bind-port".to_owned(),
        port.to_string(),
        "--daemon-address".to_owned(),
        "http://127.0.0.1:1".to_owned(),
        "--refresh-interval".to_owned(),
        "1".to_owned(),
    ]
}

/// Run to completion and return (exit code, stderr).
fn run(args: &[String]) -> (Option<i32>, String) {
    let output = Command::new(BIN)
        .args(args)
        .env_remove("ZEPHYR_WALLET_RPC_LOGIN")
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Start the server and wait for its listening line.
fn start(args: &[String]) -> Child {
    let mut child = Command::new(BIN)
        .args(args)
        .env_remove("ZEPHYR_WALLET_RPC_LOGIN")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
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
