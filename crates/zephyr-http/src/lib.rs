//! Minimal, bounded HTTP/1.1 framing shared by `zephyrd-rs` and
//! `zephyr-wallet-rpc`.
//!
//! The C++ daemons use epee's `http_server_impl_base`. This crate provides the
//! small subset both Rust binaries need, with explicit resource bounds:
//!
//! * header and body size caps ([`Limits`]);
//! * a total wall-clock deadline per request, so a slow client cannot hold a
//!   worker by trickling bytes (each read gets only the remaining budget);
//! * a fixed-size worker pool with a bounded accept queue ([`serve`]); excess
//!   connections get `503` immediately;
//! * RFC 2617 Digest authentication compatible with epee ([`digest`]).
//!
//! Nothing in this crate logs request bodies or credentials.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod digest;

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Resource limits applied to every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of the request line plus headers.
    pub max_header_bytes: usize,
    /// Maximum request body size.
    pub max_body_bytes: usize,
    /// Total time allowed to receive one complete request.
    pub request_deadline: Duration,
    /// Socket write timeout for the response.
    pub write_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_body_bytes: 16 * 1024 * 1024,
            request_deadline: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
        }
    }
}

/// Why a request could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// Socket failure.
    Io(io::Error),
    /// The total request deadline elapsed.
    Timeout,
    /// The header block exceeded [`Limits::max_header_bytes`].
    HeaderTooLarge,
    /// `Content-Length` exceeded [`Limits::max_body_bytes`].
    BodyTooLarge,
    /// The request line or headers were malformed.
    Malformed,
    /// The client closed the connection before sending a request.
    Closed,
}

impl ReadError {
    /// The HTTP status to answer with, or `None` when no answer is possible.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::Io(_) | Self::Closed => None,
            Self::Timeout => Some(408),
            Self::HeaderTooLarge => Some(431),
            Self::BodyTooLarge => Some(413),
            Self::Malformed => Some(400),
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Io(error),
        }
    }
}

/// A parsed HTTP request.
#[derive(Debug, Clone, Default)]
pub struct HttpRequest {
    /// Request method, upper case.
    pub method: String,
    /// Request path without the query string.
    pub path: String,
    /// Header names (lower case) and values, in arrival order.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Parse a request with the default [`Limits`]. Returns `Ok(None)` when
    /// the client sent nothing usable.
    pub fn read(stream: &mut TcpStream) -> io::Result<Option<Self>> {
        match Self::read_with_limits(stream, &Limits::default()) {
            Ok(request) => Ok(Some(request)),
            Err(ReadError::Io(error)) => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Parse a request under explicit limits and a total deadline.
    pub fn read_with_limits(stream: &mut TcpStream, limits: &Limits) -> Result<Self, ReadError> {
        let deadline = Instant::now() + limits.request_deadline;
        let mut buffer = Vec::with_capacity(1024);
        let mut chunk = [0_u8; 4096];
        let header_end = loop {
            if let Some(position) = find_header_end(&buffer) {
                break position;
            }
            if buffer.len() > limits.max_header_bytes {
                return Err(ReadError::HeaderTooLarge);
            }
            let read = read_before(stream, &mut chunk, deadline)?;
            if read == 0 {
                return Err(if buffer.is_empty() {
                    ReadError::Closed
                } else {
                    ReadError::Malformed
                });
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        if header_end > limits.max_header_bytes {
            return Err(ReadError::HeaderTooLarge);
        }

        let head = std::str::from_utf8(&buffer[..header_end]).map_err(|_| ReadError::Malformed)?;
        let mut lines = head.split("\r\n");
        let request_line = lines.next().ok_or(ReadError::Malformed)?;
        let mut parts = request_line.split_whitespace();
        let method = parts
            .next()
            .ok_or(ReadError::Malformed)?
            .to_ascii_uppercase();
        let target = parts.next().ok_or(ReadError::Malformed)?;
        let path = target.split('?').next().unwrap_or_default().to_owned();

        let mut headers = Vec::new();
        let mut content_length: Option<usize> = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_owned();
            if name == "content-length" {
                // Digits only (no sign, no list), and every repetition must
                // agree: conflicting lengths are the request smuggling shape.
                let parsed = parse_content_length(&value).ok_or(ReadError::Malformed)?;
                if content_length.is_some_and(|previous| previous != parsed) {
                    return Err(ReadError::Malformed);
                }
                content_length = Some(parsed);
            }
            if name == "transfer-encoding" {
                // Chunked bodies are not used by epee clients.
                return Err(ReadError::Malformed);
            }
            headers.push((name, value));
        }
        let content_length = content_length.unwrap_or(0);
        if content_length > limits.max_body_bytes {
            return Err(ReadError::BodyTooLarge);
        }

        let body_start = header_end + 4;
        let mut body = buffer[body_start..].to_vec();
        while body.len() < content_length {
            let read = read_before(stream, &mut chunk, deadline)?;
            if read == 0 {
                return Err(ReadError::Malformed);
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(content_length);
        Ok(Self {
            method,
            path,
            headers,
            body,
        })
    }

    /// First header value with `name` (case insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// A `Content-Length` value: one or more ASCII digits that fit in `usize`.
fn parse_content_length(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn read_before(
    stream: &mut TcpStream,
    chunk: &mut [u8],
    deadline: Instant,
) -> Result<usize, ReadError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(ReadError::Timeout)?;
    stream.set_read_timeout(Some(remaining))?;
    Ok(stream.read(chunk)?)
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

/// An HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// `Content-Type` header value.
    pub content_type: String,
    /// Additional headers.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// A JSON response.
    #[must_use]
    pub fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/json".to_owned(),
            headers: Vec::new(),
            body,
        }
    }

    /// A binary (epee portable storage) response.
    #[must_use]
    pub fn binary(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/octet-stream".to_owned(),
            headers: Vec::new(),
            body,
        }
    }

    /// A plain text response.
    #[must_use]
    pub fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain".to_owned(),
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// Add a header.
    #[must_use]
    pub fn with_header(mut self, name: &str, value: String) -> Self {
        self.headers.push((name.to_owned(), value));
        self
    }
}

/// Reason phrase for the status codes this crate emits.
#[must_use]
pub const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Write a complete response and close semantics (`Connection: close`).
pub fn write_response(stream: &mut TcpStream, response: &HttpResponse) -> io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        reason_phrase(response.status),
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            continue;
        }
        header.push_str(name);
        header.push_str(": ");
        header.push_str(value);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

/// Worker pool configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConfig {
    /// Number of worker threads.
    pub workers: usize,
    /// Connections allowed to wait for a worker before `503` is returned.
    pub queue: usize,
    /// Per-request limits.
    pub limits: Limits,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            workers: 4,
            queue: 64,
            limits: Limits::default(),
        }
    }
}

/// Handle one connection: read under `limits`, dispatch, write the answer.
pub fn handle_connection<H>(mut stream: TcpStream, limits: &Limits, handler: &H) -> io::Result<()>
where
    H: Fn(&HttpRequest) -> HttpResponse + ?Sized,
{
    stream.set_write_timeout(Some(limits.write_timeout))?;
    let response = match HttpRequest::read_with_limits(&mut stream, limits) {
        Ok(request) => handler(&request),
        Err(error) => match error.status() {
            Some(status) => HttpResponse::text(status, reason_phrase(status)),
            None => return Ok(()),
        },
    };
    write_response(&mut stream, &response)
}

/// Serve `listener` with a bounded worker pool until `shutdown` is set.
///
/// The listener is switched to non-blocking mode so the shutdown flag is
/// observed within about ten milliseconds. Returns after every worker exits.
pub fn serve<H>(
    listener: &TcpListener,
    shutdown: &AtomicBool,
    config: ServerConfig,
    handler: Arc<H>,
) where
    H: Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(config.queue.max(1));
    let receiver = Arc::new(Mutex::new(receiver));
    let mut workers = Vec::with_capacity(config.workers.max(1));
    for _ in 0..config.workers.max(1) {
        let receiver = Arc::clone(&receiver);
        let handler = Arc::clone(&handler);
        let limits = config.limits;
        workers.push(thread::spawn(move || loop {
            let next = match receiver.lock() {
                Ok(guard) => guard.recv(),
                Err(_) => return,
            };
            let Ok(stream) = next else {
                return;
            };
            if stream.set_nonblocking(false).is_ok() {
                let _ = handle_connection(stream, &limits, handler.as_ref());
            }
        }));
    }
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => match sender.try_send(stream) {
                Ok(()) => {}
                Err(TrySendError::Full(mut stream)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = write_response(&mut stream, &HttpResponse::text(503, "busy"));
                }
                Err(TrySendError::Disconnected(_)) => break,
            },
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    drop(sender);
    for worker in workers {
        let _ = worker.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn spawn_server(config: ServerConfig) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            serve(
                &listener,
                &flag,
                config,
                Arc::new(|request: &HttpRequest| {
                    HttpResponse::json(
                        200,
                        format!("{}:{}", request.path, request.body.len()).into_bytes(),
                    )
                }),
            );
        });
        (address, shutdown, handle)
    }

    fn exchange(address: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(request).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response
    }

    #[test]
    fn serves_and_enforces_limits() {
        let config = ServerConfig {
            workers: 2,
            queue: 4,
            limits: Limits {
                max_header_bytes: 1024,
                max_body_bytes: 16,
                request_deadline: Duration::from_millis(300),
                write_timeout: Duration::from_secs(1),
            },
        };
        let (address, shutdown, handle) = spawn_server(config);

        let ok = exchange(
            address,
            b"POST /json_rpc HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.ends_with("/json_rpc:2"));

        let big = exchange(address, b"POST /x HTTP/1.1\r\nContent-Length: 17\r\n\r\n");
        assert!(big.starts_with("HTTP/1.1 413"), "{big}");

        let mut huge = b"GET /x HTTP/1.1\r\nX: ".to_vec();
        huge.extend(std::iter::repeat_n(b'a', 2048));
        huge.extend_from_slice(b"\r\n\r\n");
        let headers = exchange(address, &huge);
        assert!(headers.starts_with("HTTP/1.1 431"), "{headers}");

        // A slow client is cut off by the total deadline, not per read.
        let mut slow = TcpStream::connect(address).unwrap();
        let started = Instant::now();
        slow.write_all(b"POST /x HTTP/1.1\r\n").unwrap();
        let mut answer = String::new();
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(50));
            if slow.write_all(b"X-Drip: 1\r\n").is_err() {
                break;
            }
        }
        let _ = slow.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 408") || answer.is_empty(),
            "{answer}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));

        shutdown.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[test]
    fn content_length_must_be_digits_and_unambiguous() {
        assert_eq!(parse_content_length("0"), Some(0));
        assert_eq!(parse_content_length("17"), Some(17));
        for bad in [
            "",
            "+5",
            "-1",
            "5 ",
            "0x10",
            "5,5",
            "99999999999999999999999",
        ] {
            assert_eq!(parse_content_length(bad), None, "{bad:?}");
        }

        let config = ServerConfig {
            workers: 1,
            queue: 2,
            limits: Limits {
                max_header_bytes: 1024,
                max_body_bytes: 64,
                request_deadline: Duration::from_millis(500),
                write_timeout: Duration::from_secs(1),
            },
        };
        let (address, shutdown, handle) = spawn_server(config);
        let conflicting = exchange(
            address,
            b"POST /json_rpc HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 10\r\n\r\n{}",
        );
        assert!(conflicting.starts_with("HTTP/1.1 400"), "{conflicting}");
        let signed = exchange(
            address,
            b"POST /json_rpc HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}",
        );
        assert!(signed.starts_with("HTTP/1.1 400"), "{signed}");
        let repeated = exchange(
            address,
            b"POST /json_rpc HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(repeated.starts_with("HTTP/1.1 200"), "{repeated}");
        shutdown.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[test]
    fn header_injection_is_dropped() {
        let response = HttpResponse::json(200, Vec::new())
            .with_header("X-Test", "a\r\nInjected: 1".to_owned());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let writer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write_response(&mut stream, &response).unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        let mut text = String::new();
        client.read_to_string(&mut text).unwrap();
        writer.join().unwrap();
        assert!(!text.contains("Injected"));
    }
}
