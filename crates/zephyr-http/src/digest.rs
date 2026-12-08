//! RFC 2617 HTTP Digest authentication, compatible with epee's `http_auth.cpp`.
//!
//! The server challenge is exactly what epee sends: two `WWW-Authenticate`
//! headers, `MD5` and `MD5-sess`, both with `qop="auth"`, realm
//! `monero-rpc`, a fresh nonce, and a `stale` flag.
//!
//! Verification is stricter than epee, without breaking any client that
//! answers the `qop="auth"` challenge (`wallet2`, curl, browsers):
//!
//! * only `qop=auth` responses are accepted. The legacy RFC 2069 form covers
//!   neither a client nonce nor a counter, so a captured header could be
//!   replayed with any request body;
//! * `cnonce` must be present and `nc` must be exactly eight hex digits that
//!   strictly increase per nonce;
//! * nonces expire after [`NONCE_TTL`] and are self-authenticating (issue
//!   time, randomness, and a keyed SHA-256 tag), so issuing a challenge
//!   stores nothing: unauthenticated clients cannot evict anyone's nonce;
//! * replay state is kept only for nonces that have authenticated, and a
//!   nonce dropped from that table can never authenticate again;
//! * `uri` must equal the complete request target, query string included
//!   (RFC 7616 section 3.4.6);
//! * username and response comparisons are constant time.
//!
//! Secrets never appear in `Debug` output or error messages.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use md5::{Digest as _, Md5};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// epee's `auth_realm`.
pub const REALM: &str = "monero-rpc";
/// Seconds a nonce stays valid after it was issued.
pub const NONCE_TTL: u64 = 300;
/// Seconds a nonce's issue time may lie in the future (clock steps).
const NONCE_FUTURE_SKEW: u64 = 60;
/// Authenticated nonces whose counters are remembered at once.
const MAX_ACTIVE_NONCES: usize = 4096;
/// Bytes of the keyed tag that authenticates a nonce.
const NONCE_TAG_BYTES: usize = 16;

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

/// Username and password for `--rpc-login`. Both are wiped on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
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

/// Replay state for nonces that have authenticated at least once.
#[derive(Default)]
struct ActiveNonces {
    /// Nonce to (issue time, highest accepted `nc`).
    counters: HashMap<String, (u64, u32)>,
    /// Nonces issued at or before this time and absent from `counters` were
    /// evicted (or never used before the table filled) and are refused.
    floor: u64,
}

/// Server-side Digest authenticator.
pub struct DigestAuth {
    credentials: Credentials,
    username_digest: [u8; 32],
    key: Zeroizing<[u8; 32]>,
    active: Mutex<ActiveNonces>,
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
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0_u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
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

/// An `nc` value: exactly eight hex digits, nonzero, below `u32::MAX` (the
/// counter could never advance past it).
fn parse_nc(text: &str) -> Option<u32> {
    if text.len() != 8 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(text, 16)
        .ok()
        .filter(|value| *value != 0 && *value != u32::MAX)
}

impl DigestAuth {
    /// Create an authenticator for one login.
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        let mut key = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(key.as_mut_slice());
        Self {
            username_digest: sha256(&[credentials.username.as_bytes()]),
            credentials,
            key,
            active: Mutex::new(ActiveNonces::default()),
        }
    }

    fn nonce_tag(&self, issued: u64, random: &[u8; 8]) -> [u8; NONCE_TAG_BYTES] {
        let digest = sha256(&[
            b"zephyr-http-digest-nonce",
            self.key.as_slice(),
            &issued.to_be_bytes(),
            random,
        ]);
        let mut tag = [0_u8; NONCE_TAG_BYTES];
        tag.copy_from_slice(&digest[..NONCE_TAG_BYTES]);
        tag
    }

    fn issue_nonce_at(&self, now: u64) -> String {
        let mut random = [0_u8; 8];
        OsRng.fill_bytes(&mut random);
        let tag = self.nonce_tag(now, &random);
        let mut bytes = Vec::with_capacity(16 + NONCE_TAG_BYTES);
        bytes.extend_from_slice(&now.to_be_bytes());
        bytes.extend_from_slice(&random);
        bytes.extend_from_slice(&tag);
        hex(&bytes)
    }

    /// The issue time of a nonce this server created, or `None` for a forged,
    /// mangled, or foreign nonce.
    fn nonce_issued(&self, nonce: &str) -> Option<u64> {
        let bytes: [u8; 16 + NONCE_TAG_BYTES] = unhex(nonce)?;
        let issued = u64::from_be_bytes(bytes[..8].try_into().ok()?);
        let random: [u8; 8] = bytes[8..16].try_into().ok()?;
        let expected = self.nonce_tag(issued, &random);
        bool::from(expected.ct_eq(&bytes[16..])).then_some(issued)
    }

    /// Fresh `WWW-Authenticate` header values, as epee's `add_challenge`.
    #[must_use]
    pub fn challenge(&self, stale: bool) -> Vec<(String, String)> {
        self.challenge_at(stale, unix_now())
    }

    fn challenge_at(&self, stale: bool, now: u64) -> Vec<(String, String)> {
        let nonce = self.issue_nonce_at(now);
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

    /// Verify the `Authorization` header of a request with `method` to the
    /// complete request target `uri` (path and query string).
    pub fn verify(&self, method: &str, uri: &str, authorization: Option<&str>) -> AuthOutcome {
        self.verify_at(method, uri, authorization, unix_now())
    }

    fn verify_at(
        &self,
        method: &str,
        target: &str,
        authorization: Option<&str>,
        now: u64,
    ) -> AuthOutcome {
        let challenge = AuthOutcome::Challenge { stale: false };
        let stale = AuthOutcome::Challenge { stale: true };
        let Some(params) = authorization.and_then(parse_params) else {
            return challenge;
        };
        let get = |key: &str| params.get(key).map(String::as_str);
        let (
            Some(username),
            Some(realm),
            Some(nonce),
            Some(uri),
            Some(response),
            Some(qop),
            Some(cnonce),
            Some(nc_text),
        ) = (
            get("username"),
            get("realm"),
            get("nonce"),
            get("uri"),
            get("response"),
            get("qop"),
            get("cnonce"),
            get("nc"),
        )
        else {
            return challenge;
        };
        let username_ok: bool = sha256(&[username.as_bytes()])
            .ct_eq(&self.username_digest)
            .into();
        if !username_ok || realm != REALM || uri != target {
            return challenge;
        }
        if !qop.eq_ignore_ascii_case("auth") || cnonce.is_empty() {
            return challenge;
        }
        let Some(nc) = parse_nc(nc_text) else {
            return challenge;
        };
        let algorithm = get("algorithm").unwrap_or("MD5");
        let mut ha1 = Zeroizing::new(md5_hex(&[username, REALM, &self.credentials.password]));
        if algorithm.eq_ignore_ascii_case("MD5-sess") {
            ha1 = Zeroizing::new(md5_hex(&[&ha1, nonce, cnonce]));
        } else if !algorithm.eq_ignore_ascii_case("MD5") {
            return challenge;
        }
        let ha2 = md5_hex(&[method, uri]);
        let expected = md5_hex(&[&ha1, nonce, nc_text, cnonce, "auth", &ha2]);
        let response_ok: bool = expected
            .as_bytes()
            .ct_eq(response.to_ascii_lowercase().as_bytes())
            .into();
        if !response_ok {
            return challenge;
        }

        // The client knows the password. Now the nonce must be ours, fresh,
        // and its counter must advance.
        let Some(issued) = self.nonce_issued(nonce) else {
            return stale;
        };
        if issued > now.saturating_add(NONCE_FUTURE_SKEW) || now.saturating_sub(issued) > NONCE_TTL
        {
            return stale;
        }
        let Ok(mut active) = self.active.lock() else {
            return challenge;
        };
        if let Some((_, last)) = active.counters.get_mut(nonce) {
            if nc <= *last {
                return stale;
            }
            *last = nc;
            return AuthOutcome::Authorized;
        }
        if issued <= active.floor {
            return stale;
        }
        if active.counters.len() >= MAX_ACTIVE_NONCES {
            active
                .counters
                .retain(|_, (issued, _)| now.saturating_sub(*issued) <= NONCE_TTL);
        }
        if active.counters.len() >= MAX_ACTIVE_NONCES {
            let oldest = active
                .counters
                .iter()
                .min_by_key(|(_, (issued, _))| *issued)
                .map(|(nonce, (issued, _))| (nonce.clone(), *issued));
            if let Some((evicted, evicted_issued)) = oldest {
                active.counters.remove(&evicted);
                active.floor = active.floor.max(evicted_issued);
                if issued <= active.floor {
                    return stale;
                }
            }
        }
        active.counters.insert(nonce.to_owned(), (issued, nc));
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
    nc: u32,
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

    /// An RFC 2069 response (`response = MD5(HA1:nonce:HA2)`, no qop).
    fn rfc2069_header(credentials: &Credentials, method: &str, uri: &str, nonce: &str) -> String {
        let ha1 = md5_hex(&[&credentials.username, REALM, &credentials.password]);
        let ha2 = md5_hex(&[method, uri]);
        let response = md5_hex(&[&ha1, nonce, &ha2]);
        format!(
            "Digest username=\"{}\",realm=\"{REALM}\",nonce=\"{nonce}\",uri=\"{uri}\",response=\"{response}\"",
            credentials.username
        )
    }

    /// `ZEPH-RS-07` / `ZR-15`: the RFC 2069 form carries no client nonce or
    /// counter, so it was replayable forever with any request body. It is
    /// refused outright, even with a valid password and fresh nonce.
    #[test]
    fn zeph_rs_07_rfc2069_downgrade_is_refused() {
        let (auth, credentials) = auth();
        let nonce = challenge_nonce(&auth.challenge(false)[0].1).unwrap();
        let header = rfc2069_header(&credentials, "POST", "/json_rpc", &nonce);
        for _ in 0..3 {
            assert_eq!(
                auth.verify("POST", "/json_rpc", Some(&header)),
                AuthOutcome::Challenge { stale: false }
            );
        }
        // A qop value other than auth is refused too.
        let auth_int = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 1, "ab")
            .replace("qop=auth", "qop=auth-int");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&auth_int)),
            AuthOutcome::Challenge { stale: false }
        );
    }

    /// `ZEPH-RS-07`: `nc` replays and non-advancing counters are stale; the
    /// counter must be eight hex digits, nonzero, and below `u32::MAX`.
    #[test]
    fn zeph_rs_07_nonce_counter_must_strictly_increase() {
        let (auth, credentials) = auth();
        let nonce = challenge_nonce(&auth.challenge(false)[0].1).unwrap();
        let at =
            |nc: u32| client_authorization(&credentials, "POST", "/json_rpc", &nonce, nc, "c1");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&at(5))),
            AuthOutcome::Authorized
        );
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&at(5))),
            AuthOutcome::Challenge { stale: true }
        );
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&at(4))),
            AuthOutcome::Challenge { stale: true }
        );
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&at(6))),
            AuthOutcome::Authorized
        );
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&at(u32::MAX))),
            AuthOutcome::Challenge { stale: false }
        );
        // Sixteen digits (the old u64 counter) and an empty cnonce fail.
        let long = at(7).replace("nc=00000007", "nc=0000000000000007");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&long)),
            AuthOutcome::Challenge { stale: false }
        );
        let empty_cnonce = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 8, "");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&empty_cnonce)),
            AuthOutcome::Challenge { stale: false }
        );
        let fresh = challenge_nonce(&auth.challenge(false)[0].1).unwrap();
        let zero = client_authorization(&credentials, "POST", "/json_rpc", &fresh, 0, "c1");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&zero)),
            AuthOutcome::Challenge { stale: false }
        );
    }

    /// `ZEPH-RS-21`: nonces expire after `NONCE_TTL`, nonces from the future
    /// and forged nonces are stale, and the TTL holds even for a nonce that
    /// already authenticated.
    #[test]
    fn zeph_rs_21_nonces_expire_and_cannot_be_forged() {
        let (auth, credentials) = auth();
        let now = 1_800_000_000;
        let nonce = challenge_nonce(&auth.challenge_at(false, now)[0].1).unwrap();
        let at =
            |nc: u32| client_authorization(&credentials, "POST", "/json_rpc", &nonce, nc, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&at(1)), now + NONCE_TTL),
            AuthOutcome::Authorized
        );
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&at(2)), now + NONCE_TTL + 1),
            AuthOutcome::Challenge { stale: true }
        );
        let unused = challenge_nonce(&auth.challenge_at(false, now)[0].1).unwrap();
        let late = client_authorization(&credentials, "POST", "/json_rpc", &unused, 1, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&late), now + 10 * NONCE_TTL),
            AuthOutcome::Challenge { stale: true }
        );
        let future = challenge_nonce(&auth.challenge_at(false, now + 3_600)[0].1).unwrap();
        let early = client_authorization(&credentials, "POST", "/json_rpc", &future, 1, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&early), now),
            AuthOutcome::Challenge { stale: true }
        );
        // Flip one hex digit of the random part: the tag no longer matches.
        let mut forged = nonce.clone().into_bytes();
        forged[20] = if forged[20] == b'0' { b'1' } else { b'0' };
        let forged = String::from_utf8(forged).unwrap();
        let header = client_authorization(&credentials, "POST", "/json_rpc", &forged, 1, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&header), now),
            AuthOutcome::Challenge { stale: true }
        );
        // Another server instance's nonces are foreign.
        let (other, _) = super::tests::auth();
        let foreign = challenge_nonce(&other.challenge_at(false, now)[0].1).unwrap();
        let header = client_authorization(&credentials, "POST", "/json_rpc", &foreign, 1, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&header), now),
            AuthOutcome::Challenge { stale: true }
        );
    }

    /// `ZEPH-RS-21`: issuing challenges stores nothing, so a flood of
    /// unauthenticated requests cannot evict a client's nonce between its
    /// challenge and its authorized request.
    #[test]
    fn zeph_rs_21_unauthenticated_challenges_cannot_evict_nonces() {
        let (auth, credentials) = auth();
        let nonce = challenge_nonce(&auth.challenge(false)[0].1).unwrap();
        for _ in 0..(MAX_ACTIVE_NONCES + 100) {
            let _ = auth.challenge(false);
            assert_eq!(
                auth.verify("POST", "/json_rpc", None),
                AuthOutcome::Challenge { stale: false }
            );
        }
        let header = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 1, "c1");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&header)),
            AuthOutcome::Authorized
        );
        assert_eq!(auth.active.lock().unwrap().counters.len(), 1);
    }

    /// A nonce dropped from a full replay table can never authenticate again,
    /// so eviction cannot reopen a replay window.
    #[test]
    fn evicted_nonces_cannot_be_replayed() {
        let (auth, credentials) = auth();
        let now = 1_800_000_000;
        // The first nonce is the single oldest one, so it is the one evicted.
        let first = challenge_nonce(&auth.challenge_at(false, now - 1)[0].1).unwrap();
        let first_header = client_authorization(&credentials, "POST", "/json_rpc", &first, 1, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&first_header), now - 1),
            AuthOutcome::Authorized
        );
        for offset in 1..=MAX_ACTIVE_NONCES as u64 {
            let nonce = challenge_nonce(&auth.challenge_at(false, now + offset / 64)[0].1).unwrap();
            let header = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 1, "c1");
            assert_eq!(
                auth.verify_at("POST", "/json_rpc", Some(&header), now + offset / 64),
                AuthOutcome::Authorized
            );
        }
        let replay = client_authorization(&credentials, "POST", "/json_rpc", &first, 2, "c1");
        assert_eq!(
            auth.verify_at("POST", "/json_rpc", Some(&replay), now + 70),
            AuthOutcome::Challenge { stale: true }
        );
    }

    /// `ZEPH-RS-21`: `uri` is bound to the complete request target, query
    /// string included, so a response for one target never authorizes
    /// another and query-string clients work.
    #[test]
    fn zeph_rs_21_uri_binds_the_full_request_target() {
        let (auth, credentials) = auth();
        let nonce = challenge_nonce(&auth.challenge(false)[0].1).unwrap();
        let with_query =
            client_authorization(&credentials, "POST", "/json_rpc?x=1", &nonce, 1, "c1");
        assert_eq!(
            auth.verify("POST", "/json_rpc?x=1", Some(&with_query)),
            AuthOutcome::Authorized
        );
        let other = client_authorization(&credentials, "POST", "/json_rpc?x=1", &nonce, 2, "c1");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&other)),
            AuthOutcome::Challenge { stale: false }
        );
        let other = client_authorization(&credentials, "POST", "/json_rpc", &nonce, 3, "c1");
        assert_eq!(
            auth.verify("POST", "/json_rpc?x=2", Some(&other)),
            AuthOutcome::Challenge { stale: false }
        );
    }

    #[test]
    fn md5_sess_is_supported_and_wrong_username_fails() {
        let (auth, credentials) = auth();
        let nonce = challenge_nonce(&auth.challenge(false)[1].1).unwrap();
        let ha1 = md5_hex(&[
            &md5_hex(&[&credentials.username, REALM, &credentials.password]),
            &nonce,
            "c9",
        ]);
        let ha2 = md5_hex(&["POST", "/json_rpc"]);
        let response = md5_hex(&[&ha1, &nonce, "00000001", "c9", "auth", &ha2]);
        let header = format!(
            "Digest username=\"alice\",realm=\"{REALM}\",nonce=\"{nonce}\",uri=\"/json_rpc\",algorithm=MD5-sess,response=\"{response}\",qop=auth,nc=00000001,cnonce=\"c9\""
        );
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&header)),
            AuthOutcome::Authorized
        );
        let mallory = Credentials::parse("mallory:s3cret").unwrap();
        let header = client_authorization(&mallory, "POST", "/json_rpc", &nonce, 2, "c9");
        assert_eq!(
            auth.verify("POST", "/json_rpc", Some(&header)),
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
