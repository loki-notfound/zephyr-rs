//! RFC 2617 HTTP Digest authentication, matching epee's `http_auth.cpp`.
//!
//! The server challenge is exactly what epee sends: two `WWW-Authenticate`
//! headers, `MD5` and `MD5-sess`, both with `qop="auth"`, realm
//! `monero-rpc`, a fresh nonce, and a `stale` flag. Clients that answer with
//! `qop=auth` or the legacy RFC 2069 form are accepted. Nonce counts must
//! strictly increase per nonce, which rejects replays.
//!
//! Secrets never appear in `Debug` output or error messages.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use md5::{Digest, Md5};
use rand_core::{OsRng, RngCore};

/// epee's `auth_realm`.
pub const REALM: &str = "monero-rpc";
/// Issued nonces remembered at once; the oldest is forgotten first.
const MAX_NONCES: usize = 1024;

/// Outcome of checking an `Authorization` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Credentials verified.
    Authorized,
    /// Answer `401` with a fresh challenge. `stale` tells the client that only
    /// the nonce was wrong.
    Challenge {
        /// RFC 2617 `stale` flag.
        stale: bool,
    },
}

/// Username and password for `--rpc-login`.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// Username.
    pub username: String,
    /// Password.
    pub password: String,
}

impl core::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Credentials {
    /// Parse `user:password` as accepted by `--rpc-login`.
    #[must_use]
    pub fn parse(login: &str) -> Option<Self> {
        let (username, password) = login.split_once(':')?;
        if username.is_empty() {
            return None;
        }
        Some(Self {
            username: username.to_owned(),
            password: password.to_owned(),
        })
    }
}

/// Server-side Digest authenticator.
pub struct DigestAuth {
    credentials: Credentials,
    nonces: Mutex<(HashMap<String, u64>, VecDeque<String>)>,
}

impl core::fmt::Debug for DigestAuth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DigestAuth")
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

fn md5_hex(parts: &[&str]) -> String {
    let mut hasher = Md5::new();
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            hasher.update(b":");
        }
        hasher.update(part.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Constant-time byte comparison.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Parse a `Digest k=v, k="v"` parameter list.
fn parse_params(value: &str) -> Option<HashMap<String, String>> {
    let rest = value.trim().strip_prefix("Digest")?.trim_start();
    let mut params = HashMap::new();
    let mut chars = rest.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' {
                break;
            }
            key.push(c);
            chars.next();
        }
        if chars.next() != Some('=') {
            return None;
        }
        let mut val = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '\\' => val.push(chars.next()?),
                    '"' => break,
                    c => val.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                val.push(c);
                chars.next();
            }
        }
        params.insert(key.trim().to_ascii_lowercase(), val.trim().to_owned());
    }
    Some(params)
}

impl DigestAuth {
    /// Create an authenticator for one login.
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            nonces: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    fn issue_nonce(&self) -> String {
        let mut bytes = [0_u8; 16];
        OsRng.fill_bytes(&mut bytes);
        let nonce: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if let Ok(mut guard) = self.nonces.lock() {
            let (map, order) = &mut *guard;
            if order.len() >= MAX_NONCES {
                if let Some(oldest) = order.pop_front() {
                    map.remove(&oldest);
                }
            }
            map.insert(nonce.clone(), 0);
            order.push_back(nonce.clone());
        }
        nonce
    }

    /// Fresh `WWW-Authenticate` header values, as epee's `add_challenge`.
    #[must_use]
    pub fn challenge(&self, stale: bool) -> Vec<(String, String)> {
        let nonce = self.issue_nonce();
        ["MD5", "MD5-sess"]
            .iter()
            .map(|algorithm| {
                (
                    "WWW-Authenticate".to_owned(),
                    format!(
                        "Digest qop=\"auth\",algorithm={algorithm},realm=\"{REALM}\",nonce=\"{nonce}\",stale={stale}"
                    ),
                )
            })
            .collect()
    }

    /// Verify the `Authorization` header of a request with `method` to `path`.
    pub fn verify(&self, method: &str, path: &str, authorization: Option<&str>) -> AuthOutcome {
        let challenge = AuthOutcome::Challenge { stale: false };
        let Some(params) = authorization.and_then(parse_params) else {
            return challenge;
        };
        let get = |key: &str| params.get(key).map(String::as_str);
        let (Some(username), Some(realm), Some(nonce), Some(uri), Some(response)) = (
            get("username"),
            get("realm"),
            get("nonce"),
            get("uri"),
            get("response"),
        ) else {
            return challenge;
        };
        if username != self.credentials.username || realm != REALM {
            return challenge;
        }
        if uri.split('?').next() != Some(path) {
            return challenge;
        }
        let algorithm = get("algorithm").unwrap_or("MD5");
        let qop = get("qop");
        let cnonce = get("cnonce").unwrap_or("");
        let nc_text = get("nc").unwrap_or("");

        let mut ha1 = md5_hex(&[username, REALM, &self.credentials.password]);
        if algorithm.eq_ignore_ascii_case("MD5-sess") {
            if cnonce.is_empty() {
                return challenge;
            }
            ha1 = md5_hex(&[&ha1, nonce, cnonce]);
        } else if !algorithm.eq_ignore_ascii_case("MD5") {
            return challenge;
        }
        let ha2 = md5_hex(&[method, uri]);
        let expected = match qop {
            Some("auth") => md5_hex(&[&ha1, nonce, nc_text, cnonce, "auth", &ha2]),
            None => md5_hex(&[&ha1, nonce, &ha2]),
            Some(_) => return challenge,
        };
        if !constant_time_eq(
            expected.as_bytes(),
            response.to_ascii_lowercase().as_bytes(),
        ) {
            return challenge;
        }

        // The response is valid for some nonce: now check it is ours and fresh.
        let Ok(mut guard) = self.nonces.lock() else {
            return challenge;
        };
        let Some(last) = guard.0.get_mut(nonce) else {
            return AuthOutcome::Challenge { stale: true };
        };
        let counter = if qop.is_some() {
            match u64::from_str_radix(nc_text, 16) {
                Ok(value) => value,
                Err(_) => return challenge,
            }
        } else {
            *last + 1
        };
        if counter <= *last {
            return AuthOutcome::Challenge { stale: true };
        }
        *last = counter;
        AuthOutcome::Authorized
    }
}

/// Build a client `Authorization` header for a challenge (used by tests and
/// by the daemon client when `--daemon-login` is set).
#[must_use]
pub fn client_authorization(
    credentials: &Credentials,
    method: &str,
    uri: &str,
    nonce: &str,
    nc: u64,
    cnonce: &str,
) -> String {
    let ha1 = md5_hex(&[&credentials.username, REALM, &credentials.password]);
    let ha2 = md5_hex(&[method, uri]);
    let nc = format!("{nc:08x}");
    let response = md5_hex(&[&ha1, nonce, &nc, cnonce, "auth", &ha2]);
    format!(
        "Digest username=\"{}\",realm=\"{REALM}\",nonce=\"{nonce}\",uri=\"{uri}\",algorithm=MD5,response=\"{response}\",qop=auth,nc={nc},cnonce=\"{cnonce}\"",
        credentials.username
    )
}

/// Extract the nonce from a `WWW-Authenticate` value.
#[must_use]
pub fn challenge_nonce(value: &str) -> Option<String> {
    parse_params(value)?.remove("nonce")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> (DigestAuth, Credentials) {
        let credentials = Credentials::parse("alice:s3cret").unwrap();
        (DigestAuth::new(credentials.clone()), credentials)
    }

    #[test]
    fn rfc2617_known_answer() {
        // RFC 2617 section 3.5 example values.
        let ha1 = md5_hex(&["Mufasa", "testrealm@host.com", "Circle Of Life"]);
        let ha2 = md5_hex(&["GET", "/dir/index.html"]);
        let response = md5_hex(&[
            &ha1,
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            "00000001",
            "0a4f113b",
            "auth",
            &ha2,
        ]);
        assert_eq!(response, "6629fae49393a05397450978507c4ef1");
    }

    #[test]
    fn challenge_matches_epee_format() {
        let (auth, _) = auth();
        let headers = auth.challenge(false);
        assert_eq!(headers.len(), 2);
        assert!(headers[0]
            .1
            .starts_with("Digest qop=\"auth\",algorithm=MD5,realm=\"monero-rpc\",nonce=\""));
        assert!(headers[0].1.ends_with(",stale=false"));
        assert!(headers[1].1.contains("algorithm=MD5-sess"));
    }

    #[test]
    fn accepts_valid_and_rejects_replay_and_wrong_password() {
        let (auth, credentials) = auth();
        let nonce = challenge_nonce(&auth.challenge(false)[0].1).unwrap();
        let header = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 1, "abcd");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&header)),
            AuthOutcome::Authorized
        );
        // Same nc again is a replay.
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&header)),
            AuthOutcome::Challenge { stale: true }
        );
        let next = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 2, "abcd");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&next)),
            AuthOutcome::Authorized
        );

        let wrong = Credentials::parse("alice:nope").unwrap();
        let bad = client_authorization(&wrong, "POST", "/json_rpc", &nonce, 3, "abcd");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&bad)),
            AuthOutcome::Challenge { stale: false }
        );
        // Unknown nonce with a correct response is stale.
        let unknown = client_authorization(&credentials, "POST", "/json_rpc", "00ff", 1, "abcd");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&unknown)),
            AuthOutcome::Challenge { stale: true }
        );
        // A response bound to another path is refused.
        let other = client_authorization(&credentials, "POST", "/other", &nonce, 4, "abcd");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&other)),
            AuthOutcome::Challenge { stale: false }
        );
        assert_eq!(
            auth.verify("POST", "/json_rpc", None),
            AuthOutcome::Challenge { stale: false }
        );
    }

    #[test]
    fn debug_output_redacts_password() {
        let (auth, credentials) = auth();
        assert!(!format!("{credentials:?}").contains("s3cret"));
        assert!(!format!("{auth:?}").contains("s3cret"));
    }
}
