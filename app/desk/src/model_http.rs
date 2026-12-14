//! The one model client: an OpenAI-compatible `/v1/chat/completions` call to a LOCAL server, over
//! a plain socket. The endpoint must be a loopback address, or the client is not made (the rule
//! Core's own `Ollama` client keeps). No credential is sent and no redirect is followed.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use endora_foundation::application::DiagnosisModel;
use serde_json::{Value, json};

use crate::ports::{AdvisoryModel, Usage};

/// Most bytes of a reply that are read.
const MAX_REPLY: usize = 1024 * 1024;
/// The most tokens a reply may use.
const MAX_TOKENS: u64 = 800;

/// A loopback chat-completions endpoint.
pub struct OpenAiCompat {
    label: String,
    addr: SocketAddr,
    host_header: String,
    model: String,
    reasoning_none: bool,
    no_thinking: bool,
    connect: Duration,
    read: Duration,
    usage: Mutex<Usage>,
}

impl OpenAiCompat {
    /// A client for `hostport` (`127.0.0.1:11437`, `localhost:11434`, `[::1]:11434`).
    /// `reasoning_none` sends `reasoning_effort: "none"` (the NAS's Ollama needs it).
    ///
    /// # Errors
    /// A sentence when `hostport` is not a plain `host:port` or resolves to any address that is
    /// not loopback.
    pub fn new(
        label: &str,
        hostport: &str,
        model: &str,
        reasoning_none: bool,
    ) -> Result<Self, String> {
        let bad = |why: &str| format!("model `{label}`: {why}");
        if hostport.is_empty()
            || hostport.contains("//")
            || hostport.contains('/')
            || hostport.chars().any(char::is_whitespace)
        {
            return Err(bad("the endpoint must be HOST:PORT"));
        }
        let (host, port) = hostport
            .rsplit_once(':')
            .ok_or_else(|| bad("the endpoint must be HOST:PORT"))?;
        let port: u16 = port.parse().map_err(|_| bad("the port is not a number"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) if host.eq_ignore_ascii_case("localhost") => (host, port)
                .to_socket_addrs()
                .map_err(|_| bad("localhost does not resolve"))?
                .collect(),
            Err(_) => {
                return Err(bad(
                    "only a loopback address is allowed (an IP literal or localhost)",
                ));
            }
        };
        if addrs.is_empty() || addrs.iter().any(|a| !a.ip().is_loopback()) {
            return Err(bad("only a loopback address is allowed"));
        }
        Ok(Self {
            label: label.to_owned(),
            addr: addrs[0],
            host_header: hostport.to_owned(),
            model: model.to_owned(),
            reasoning_none,
            no_thinking: false,
            connect: Duration::from_secs(5),
            read: Duration::from_secs(120),
            usage: Mutex::new(Usage::default()),
        })
    }

    /// Sends `enable_thinking: false` (a server's native switch for a model that thinks by
    /// default). It combines with `reasoning_none`.
    #[must_use]
    pub const fn with_no_thinking(mut self, no_thinking: bool) -> Self {
        self.no_thinking = no_thinking;
        self
    }

    /// The connect and read wall clocks (5 s and 120 s unless changed).
    #[must_use]
    pub const fn with_timeouts(mut self, connect: Duration, read: Duration) -> Self {
        self.connect = connect;
        self.read = read;
        self
    }

    fn post(&self, body: &str) -> Result<Vec<u8>, String> {
        let mut s = TcpStream::connect_timeout(&self.addr, self.connect)
            .map_err(|e| format!("cannot connect: {}", e.kind()))?;
        s.set_read_timeout(Some(self.read))
            .map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(self.connect))
            .map_err(|e| e.to_string())?;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host_header,
            body.len()
        );
        s.write_all(req.as_bytes())
            .map_err(|e| format!("cannot send: {}", e.kind()))?;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > MAX_REPLY {
                        return Err("the reply is too large".into());
                    }
                }
                Err(e) if out.is_empty() => return Err(format!("no reply: {}", e.kind())),
                // A reply cut by the read clock after some bytes: use what came if it parses.
                Err(_) => break,
            }
        }
        if out.is_empty() {
            return Err("the server closed the connection without a reply".into());
        }
        Ok(out)
    }
}

/// The body of an HTTP/1.1 reply, from its status line to its end: only `200` is accepted, and
/// a chunked body is joined.
fn body_of(raw: &[u8]) -> Result<Vec<u8>, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("not an HTTP reply")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = &raw[split + 4..];
    let mut lines = head.lines();
    let status = lines.next().unwrap_or("");
    let mut parts = status.split_whitespace();
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err("not an HTTP reply".into());
    }
    if parts.next() != Some("200") {
        return Err(format!(
            "the server answered {}",
            status.chars().take(40).collect::<String>()
        ));
    }
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if !chunked {
        return Ok(body.to_vec());
    }
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let eol = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("a chunk is cut short")?;
        let size_text = String::from_utf8_lossy(&rest[..eol]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "a chunk size is not a number")?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size {
            return Err("a chunk is cut short".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).ok_or("a chunk is cut short")?;
    }
}

impl DiagnosisModel for OpenAiCompat {
    fn ask(&self, prompt: &str) -> Result<String, String> {
        let mut req = json!({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "seed": 7,
            "max_tokens": MAX_TOKENS,
            "stream": false,
        });
        if self.reasoning_none {
            req["reasoning_effort"] = json!("none");
        }
        if self.no_thinking {
            req["enable_thinking"] = json!(false);
        }
        let raw = self.post(&req.to_string())?;
        let body = body_of(&raw)?;
        let v: Value =
            serde_json::from_slice(&body).map_err(|_| "the reply is not JSON".to_owned())?;
        let content = v["choices"][0]["message"]["content"]
            .as_str()
            .ok_or("the reply has no text")?
            .to_owned();
        let mut u = self.usage.lock().map_err(|_| "usage lock".to_owned())?;
        u.calls += 1;
        u.prompt_tokens += v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
        u.completion_tokens += v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
        Ok(content)
    }
}

impl AdvisoryModel for OpenAiCompat {
    fn label(&self) -> &str {
        &self.label
    }
    fn take_usage(&self) -> Usage {
        self.usage
            .lock()
            .map(|mut u| std::mem::take(&mut *u))
            .unwrap_or_default()
    }
}
