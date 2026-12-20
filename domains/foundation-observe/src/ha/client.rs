//! The one HTTP client: a fresh hardened agent per call, a fixed set of headers, one total
//! deadline and a body cap. It never follows a redirect, never uses a proxy and never retries.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::address::LocalHostUrl;
use super::grammar::{entity_id_ok, word_ok};
use super::token::TokenFile;
use super::{HaError, HaResult};

/// The largest response body read, in bytes.
pub const BODY_CAP: usize = 65_536;
/// The largest request body sent, in bytes.
pub const MAX_POST_BODY: usize = 8192;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const CONTENT_JSON: &str = "application/json";
const AGENT_NAME: &str = "endora-ha-adapter/1";

/// One answer: its status, whether it declared `application/json`, and its body (read only for
/// a 200; empty otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaResponse {
    /// The status code.
    pub status: u16,
    /// Whether the content type is `application/json`.
    pub json: bool,
    /// The body, at most the cap.
    pub body: Vec<u8>,
}

/// The client of one configured base URL. The token goes only to that host and port.
pub struct HaClient {
    url: LocalHostUrl,
    token: TokenFile,
    timeout: Duration,
    body_cap: usize,
    connects: AtomicUsize,
}

impl HaClient {
    /// A client of `url`, reading its bearer token from `token` on every call.
    #[must_use]
    pub const fn new(url: LocalHostUrl, token: TokenFile) -> Self {
        Self {
            url,
            token,
            timeout: DEFAULT_TIMEOUT,
            body_cap: BODY_CAP,
            connects: AtomicUsize::new(0),
        }
    }

    /// The one total deadline of a call: connect, send and the whole body.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// A smaller (or larger) response body cap.
    #[must_use]
    pub const fn with_body_cap(mut self, cap: usize) -> Self {
        self.body_cap = cap;
        self
    }

    /// The response body cap.
    #[must_use]
    pub const fn body_cap(&self) -> usize {
        self.body_cap
    }

    /// Whether the base URL is https (validated, but its handshake is not modelled: every call
    /// is refused before a socket).
    #[must_use]
    pub fn requires_tls(&self) -> bool {
        self.url.scheme() == "https"
    }

    /// The send path's preflight (Slice 7h, gate G11): the token file is opened through the
    /// hardened reader and judged (no link, not a pipe, a regular file of the expected user,
    /// mode 0600, one line), exactly as a call reads it, and the value is dropped at once. No
    /// socket is opened.
    ///
    /// # Errors
    /// `HTTP_TLS_NOT_MODELLED` (checked first, as a call does), or a token code.
    pub fn check_token(&self) -> HaResult<()> {
        if self.requires_tls() {
            return Err(HaError("HTTP_TLS_NOT_MODELLED"));
        }
        self.token.read().map(drop)
    }

    /// How many connections this client has tried to open.
    #[must_use]
    pub fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    /// `GET /api/states/ENTITY`.
    ///
    /// # Errors
    /// `REQUEST_PATH_REFUSED`, `HTTP_TLS_NOT_MODELLED`, a token code, or a transport code
    /// (`HTTP_TIMEOUT`, `HTTP_CONNECT_FAILED`, `HTTP_RESET`, `HTTP_TRUNCATED`,
    /// `HTTP_TOO_LARGE`, `HTTP_REDIRECT_REFUSED`, `HTTP_MALFORMED`).
    pub fn get(&self, path: &str) -> HaResult<HaResponse> {
        let ok = path.strip_prefix("/api/states/").is_some_and(entity_id_ok);
        if !ok {
            return Err(HaError("REQUEST_PATH_REFUSED"));
        }
        self.call(path, None)
    }

    /// `POST /api/services/DOMAIN/SERVICE` with a JSON body of at most 8192 bytes.
    ///
    /// # Errors
    /// `REQUEST_PATH_REFUSED`, `REQUEST_BODY_REFUSED`, then as [`HaClient::get`].
    pub fn post(&self, path: &str, body: &[u8]) -> HaResult<HaResponse> {
        let ok = path
            .strip_prefix("/api/services/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(domain, service)| word_ok(domain) && word_ok(service));
        if !ok {
            return Err(HaError("REQUEST_PATH_REFUSED"));
        }
        if body.len() > MAX_POST_BODY {
            return Err(HaError("REQUEST_BODY_REFUSED"));
        }
        self.call(path, Some(body))
    }

    fn agent(&self) -> ureq::Agent {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .https_only(false)
            .proxy(None)
            .save_redirect_history(false)
            .user_agent(AGENT_NAME)
            .build();
        ureq::Agent::new_with_config(config)
    }

    fn call(&self, path: &str, body: Option<&[u8]>) -> HaResult<HaResponse> {
        if self.requires_tls() {
            return Err(HaError("HTTP_TLS_NOT_MODELLED"));
        }
        let secret = self.token.read()?;
        let url = format!("http://{}:{}{path}", self.url.host(), self.url.port());
        let bearer = format!("Bearer {}", secret.reveal());
        let agent = self.agent();
        self.connects.fetch_add(1, Ordering::SeqCst);
        let sent = match body {
            None => agent
                .get(&url)
                .header("Authorization", &bearer)
                .header("Accept", CONTENT_JSON)
                .header("Accept-Encoding", "identity")
                .header("Connection", "close")
                .call(),
            Some(bytes) => agent
                .post(&url)
                .header("Authorization", &bearer)
                .header("Accept", CONTENT_JSON)
                .header("Accept-Encoding", "identity")
                .header("Connection", "close")
                .header("Content-Type", CONTENT_JSON)
                .send(bytes),
        };
        let mut resp = sent.map_err(|e| fault_of(&e))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(HaError("HTTP_REDIRECT_REFUSED"));
        }
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok());
        let json = header("content-type").is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case(CONTENT_JSON))
        });
        if let Some(length) = header("content-length") {
            let declared = length
                .trim()
                .parse::<u64>()
                .map_err(|_| HaError("HTTP_MALFORMED"))?;
            if declared > self.body_cap as u64 {
                return Err(HaError("HTTP_TOO_LARGE"));
            }
        }
        if status != 200 {
            return Ok(HaResponse {
                status,
                json,
                body: Vec::new(),
            });
        }
        let body = resp
            .body_mut()
            .with_config()
            .limit(self.body_cap as u64)
            .read_to_vec()
            .map_err(|e| fault_of(&e))?;
        Ok(HaResponse { status, json, body })
    }
}

/// The fixed code of a transport error: never its text.
fn fault_of(e: &ureq::Error) -> HaError {
    HaError(match e {
        ureq::Error::Timeout(_) => "HTTP_TIMEOUT",
        ureq::Error::ConnectionFailed | ureq::Error::HostNotFound => "HTTP_CONNECT_FAILED",
        ureq::Error::BodyExceedsLimit(_) => "HTTP_TOO_LARGE",
        ureq::Error::Io(io) => match io.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => "HTTP_TIMEOUT",
            ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable => "HTTP_CONNECT_FAILED",
            ErrorKind::UnexpectedEof => "HTTP_TRUNCATED",
            _ => "HTTP_RESET",
        },
        _ => "HTTP_MALFORMED",
    })
}

impl core::fmt::Debug for HaClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HaClient({}:{})", self.url.host(), self.url.port())
    }
}
