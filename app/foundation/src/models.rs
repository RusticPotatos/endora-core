//! Read-only loopback model discovery and the one approved writer (work #311, Slice 9a).
//!
//! `models discover` asks a local model server which models it serves: exactly `127.0.0.1:PORT` (no
//! name is ever resolved, so no DNS lookup can happen), one plain `GET` with no credential, no
//! redirect followed, bounded in time (connect, per read, total) and in bytes (header, body, model
//! count). It writes nothing. A model id from a server is hostile until proven otherwise: it must
//! pass a strict allowlist before it may become a word of a `model` line, and a refused id is never
//! echoed. Labels are never taken from server text.
//!
//! `models add --yes` is the only writer: it checks the whole `desk.conf` chain (no symbolic link,
//! owner-only directories and file) before it reads the file or makes any network call, asks that one
//! server again, requires the exact id typed to be served NOW, and replaces `desk.conf` atomically.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::home::{self, Codes, is_control, output_ok, read_desk_view};

/// The time and size bounds of one probe.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The most a connect may take.
    pub connect: Duration,
    /// The most one read may wait.
    pub read: Duration,
    /// The most the whole probe may take.
    pub total: Duration,
    /// The largest body read (decoded bytes for a chunked reply).
    pub max_body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_millis(500),
            read: Duration::from_millis(1500),
            total: Duration::from_secs(3),
            max_body: 256 * 1024,
        }
    }
}

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_LINES: usize = 64;
const MAX_MODELS: usize = 256;
const MAX_MODEL_ID: usize = 128;
const MAX_JSON_DEPTH: usize = 16;

/// The targets `models discover` probes when none is named. Tests never use them.
pub const DEFAULT_PROBES: [(&str, &str); 3] = [
    ("ollama", "127.0.0.1:11434"),
    ("llama-or-mlx", "127.0.0.1:8080"),
    ("lm-studio", "127.0.0.1:1234"),
];

/// The model options the Desk knows.
pub const MODEL_OPTIONS: [&str; 2] = ["reasoning-none", "no-thinking"];

struct Kind {
    name: &'static str,
    path: &'static str,
    candidates: &'static [&'static str],
    ollama_shape: bool,
}

const KINDS: [Kind; 4] = [
    Kind {
        name: "ollama",
        path: "/api/tags",
        candidates: &["ollama"],
        ollama_shape: true,
    },
    Kind {
        name: "llama-or-mlx",
        path: "/v1/models",
        candidates: &["llama-server", "mlx-lm"],
        ollama_shape: false,
    },
    Kind {
        name: "lm-studio",
        path: "/v1/models",
        candidates: &["lm-studio"],
        ollama_shape: false,
    },
    Kind {
        name: "openai-compat",
        path: "/v1/models",
        candidates: &["openai-compat"],
        ollama_shape: false,
    },
];

/// The port of a target that is exactly `127.0.0.1:PORT`, PORT 1 to 65535 with no sign, leading
/// zero or space. Everything else (`0.0.0.0`, a LAN address, a name, `localhost`, `127.0.0.2`,
/// `127.1`, `[::1]`, a mapped address, userinfo, a path) is refused before any socket exists.
///
/// # Errors
/// `TARGET_FORMAT`, `TARGET_NOT_LOOPBACK` or `TARGET_PORT`.
pub fn parse_target(target: &str) -> Result<u16, &'static str> {
    let (host, port) = target.rsplit_once(':').ok_or("TARGET_FORMAT")?;
    if host != "127.0.0.1" {
        return Err("TARGET_NOT_LOOPBACK");
    }
    let shaped = (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && !port.starts_with('0');
    if !shaped {
        return Err("TARGET_PORT");
    }
    port.parse::<u16>().map_err(|_| "TARGET_PORT")
}

/// Why a probe stopped: `refused` (the reply broke a rule) or `unreachable`, and a fixed code.
type Stop = (&'static str, &'static str);

struct Conn {
    stream: TcpStream,
    deadline: Instant,
    read: Duration,
    buf: Vec<u8>,
}

impl Conn {
    /// Reads one more block into the buffer; 0 at the end of the stream.
    fn more(&mut self) -> Result<usize, Stop> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(("unreachable", "DEADLINE_EXCEEDED"));
        }
        let wait = self
            .read
            .min(self.deadline - now)
            .max(Duration::from_millis(1));
        self.stream
            .set_read_timeout(Some(wait))
            .map_err(|_| ("unreachable", "READ_FAILED"))?;
        let mut block = [0u8; 4096];
        match self.stream.read(&mut block) {
            Ok(n) => {
                self.buf.extend_from_slice(&block[..n]);
                Ok(n)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Err((
                    "unreachable",
                    if Instant::now() >= self.deadline {
                        "DEADLINE_EXCEEDED"
                    } else {
                        "READ_TIMEOUT"
                    },
                ))
            }
            Err(_) => Err(("unreachable", "READ_FAILED")),
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A 200 reply: its `Server` header (printable ASCII, at most 64 characters, else empty) and body.
pub struct Reply {
    /// The `Server` header, cleaned.
    pub server: String,
    /// The body, decoded when chunked.
    pub body: Vec<u8>,
}

/// One `GET path` to `127.0.0.1:port`: no redirect, no credential, bounded in time and bytes.
///
/// # Errors
/// Why it stopped (see [`Stop`]): never a byte of the reply.
pub fn http_get(port: u16, path: &str, lim: &Limits) -> Result<Reply, Stop> {
    let deadline = Instant::now() + lim.total;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = TcpStream::connect_timeout(&addr, lim.connect.min(lim.total)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            ("unreachable", "CONNECT_TIMEOUT")
        } else {
            ("unreachable", "CONNECT_FAILED")
        }
    })?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: endora-foundation/1\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.set_write_timeout(Some(lim.read));
    let mut c = Conn {
        stream,
        deadline,
        read: lim.read,
        buf: Vec::new(),
    };
    c.stream
        .write_all(request.as_bytes())
        .map_err(|_| ("unreachable", "READ_FAILED"))?;
    let head_end = loop {
        if let Some(at) = find(&c.buf, b"\r\n\r\n") {
            break at;
        }
        if c.buf.len() > MAX_HEADER_BYTES {
            return Err(("refused", "HEADER_TOO_LARGE"));
        }
        if c.more()? == 0 {
            return Err(("refused", "RESPONSE_INVALID"));
        }
    };
    if head_end > MAX_HEADER_BYTES {
        return Err(("refused", "HEADER_TOO_LARGE"));
    }
    let head: String = c.buf[..head_end].iter().map(|b| char::from(*b)).collect();
    let rest = c.buf[head_end + 4..].to_vec();
    let lines: Vec<&str> = head.split("\r\n").collect();
    let status = status_of(lines[0]).ok_or(("refused", "RESPONSE_INVALID"))?;
    if lines.len() > MAX_HEADER_LINES {
        return Err(("refused", "RESPONSE_INVALID"));
    }
    let mut server = String::new();
    let (mut te, mut cl): (Option<String>, Option<String>) = (None, None);
    for line in &lines[1..] {
        let (name, value) = line.split_once(':').ok_or(("refused", "HEADER_INVALID"))?;
        let name_ok = (1..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !name_ok {
            return Err(("refused", "HEADER_INVALID"));
        }
        let value = value.trim().to_owned();
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" if te.is_some() => return Err(("refused", "HEADER_INVALID")),
            "content-length" if cl.is_some() => return Err(("refused", "HEADER_INVALID")),
            "transfer-encoding" => te = Some(value),
            "content-length" => cl = Some(value),
            "server" => {
                let clean = value.len() <= 64 && value.chars().all(|ch| (' '..='~').contains(&ch));
                server = if clean { value } else { String::new() };
            }
            _ => {}
        }
    }
    match status {
        300..=399 => return Err(("refused", "REDIRECT_REFUSED")),
        401 | 403 => return Err(("refused", "AUTH_REQUIRED")),
        200 => {}
        _ => return Err(("refused", "HTTP_STATUS_REFUSED")),
    }
    c.buf = rest;
    let body = match (te, cl) {
        (Some(t), None) if t.eq_ignore_ascii_case("chunked") => chunked(&mut c, lim.max_body)?,
        (Some(_), _) => return Err(("refused", "HEADER_INVALID")),
        (None, Some(n)) => {
            let ok = (1..=12).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
            let want: usize = n
                .parse()
                .ok()
                .filter(|_| ok)
                .ok_or(("refused", "HEADER_INVALID"))?;
            if want > lim.max_body {
                return Err(("refused", "BODY_TOO_LARGE"));
            }
            while c.buf.len() < want {
                if c.more()? == 0 {
                    return Err(("refused", "BODY_TRUNCATED"));
                }
            }
            c.buf.truncate(want);
            std::mem::take(&mut c.buf)
        }
        (None, None) => {
            while c.more()? > 0 {
                if c.buf.len() > lim.max_body {
                    return Err(("refused", "BODY_TOO_LARGE"));
                }
            }
            if c.buf.len() > lim.max_body {
                return Err(("refused", "BODY_TOO_LARGE"));
            }
            std::mem::take(&mut c.buf)
        }
    };
    Ok(Reply { server, body })
}

/// `HTTP/1.0 NNN` or `HTTP/1.1 NNN`, optionally followed by a space and printable text.
fn status_of(line: &str) -> Option<u16> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let (code, tail) = rest.split_at_checked(3)?;
    if !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let tail_ok = tail.is_empty()
        || tail
            .strip_prefix(' ')
            .is_some_and(|t| t.chars().all(|ch| (' '..='~').contains(&ch)));
    tail_ok.then(|| code.parse().ok()).flatten()
}

fn chunked(c: &mut Conn, cap: usize) -> Result<Vec<u8>, Stop> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(at) = find(&c.buf, b"\r\n") {
                break at;
            }
            if c.buf.len() > 64 {
                return Err(("refused", "RESPONSE_INVALID"));
            }
            if c.more()? == 0 {
                return Err(("refused", "BODY_TRUNCATED"));
            }
        };
        let line = String::from_utf8_lossy(&c.buf[..line_end]).into_owned();
        c.buf.drain(..line_end + 2);
        let (hex, ext) = line
            .split_once(';')
            .map_or((line.as_str(), None), |(h, e)| (h, Some(e)));
        let hex_ok = (1..=8).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex_ok || ext.is_some_and(|e| !e.chars().all(|ch| (' '..='~').contains(&ch))) {
            return Err(("refused", "RESPONSE_INVALID"));
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| ("refused", "RESPONSE_INVALID"))?;
        if size == 0 {
            return Ok(body);
        }
        if size > cap.saturating_sub(body.len()) {
            return Err(("refused", "BODY_TOO_LARGE"));
        }
        while c.buf.len() < size + 2 {
            if c.more()? == 0 {
                return Err(("refused", "BODY_TRUNCATED"));
            }
        }
        body.extend_from_slice(&c.buf[..size]);
        if &c.buf[size..size + 2] != b"\r\n" {
            return Err(("refused", "RESPONSE_INVALID"));
        }
        c.buf.drain(..size + 2);
    }
}

/// Codes that forbid a server-supplied name from becoming a `model` word. Empty: allowed. The
/// allowlist is `A-Z a-z 0-9 . _ : / + -`, at most 128 characters, starting with a letter or digit
/// (never an option flag), no `..`.
pub fn sanitize_model_id(id: &str) -> Codes {
    let mut f = Codes::new();
    if id.is_empty() {
        f.insert("MODEL_ID_EMPTY");
        return f;
    }
    if id.chars().any(char::is_whitespace) {
        f.insert("MODEL_ID_WHITESPACE");
    }
    if id.contains('#') {
        f.insert("MODEL_ID_HASH");
    }
    if id.chars().any(is_control) {
        f.insert("MODEL_ID_CONTROL");
    }
    if id.chars().count() > MAX_MODEL_ID {
        f.insert("MODEL_ID_TOO_LONG");
    }
    let allowed = |ch: char| ch.is_ascii_alphanumeric() || "._:/+-".contains(ch);
    if id
        .chars()
        .any(|ch| !(allowed(ch) || ch.is_whitespace() || ch == '#' || is_control(ch)))
    {
        f.insert("MODEL_ID_CHAR_NOT_ALLOWED");
    }
    if !id
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
    {
        f.insert("MODEL_ID_START");
    }
    if id.contains("..") {
        f.insert("MODEL_ID_DOTDOT");
    }
    f
}

/// A label: `[a-z][a-z0-9-]{0,31}`.
fn label_ok(label: &str) -> bool {
    (1..=32).contains(&label.len())
        && label.starts_with(|ch: char| ch.is_ascii_lowercase())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One model a server listed: its position, and either its id and proposed label or the codes that
/// refused it (a refused id is never kept).
pub struct Listed {
    /// Its position in the server's list (from 0).
    pub index: usize,
    /// The id, when it passed [`sanitize_model_id`].
    pub id: Option<String>,
    /// `PREFIX-N`, when it passed.
    pub label: Option<String>,
    /// Why it was refused.
    pub codes: Codes,
}

/// The result of probing one target.
pub struct Probed {
    /// The kind asked for, or `unknown`.
    pub kind: &'static str,
    /// `found`, `refused` or `unreachable`.
    pub status: &'static str,
    /// `OK` or the code that stopped it.
    pub code: &'static str,
    /// The target, kept only when it passed [`parse_target`].
    pub hostport: Option<String>,
    /// Which server answered (`ambiguous` when nothing told the candidates apart).
    pub identity: &'static str,
    /// `kind`, `fingerprint-hint` or `none`.
    pub basis: &'static str,
    /// The servers that use this port and path.
    pub candidates: &'static [&'static str],
    /// The models listed.
    pub models: Vec<Listed>,
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn probe_one(
    kind: &str,
    target: &str,
    lim: &Limits,
    counters: &mut Vec<(&'static str, usize)>,
) -> Probed {
    let mut out = Probed {
        kind: "unknown",
        status: "refused",
        code: "TARGET_REFUSED",
        hostport: None,
        identity: "",
        basis: "",
        candidates: &[],
        models: Vec::new(),
    };
    let Some(k) = KINDS.iter().find(|k| k.name == kind) else {
        return out;
    };
    out.kind = k.name;
    let Ok(port) = parse_target(target) else {
        return out;
    };
    out.hostport = Some(target.to_owned());
    let reply = match http_get(port, k.path, lim) {
        Ok(r) => r,
        Err((status, code)) => {
            out.status = status;
            out.code = code;
            return out;
        }
    };
    out.status = "refused";
    let doc: Value = match serde_json::from_slice(&reply.body) {
        Ok(v) if depth(&v) <= MAX_JSON_DEPTH => v,
        _ => {
            out.code = "JSON_INVALID";
            return out;
        }
    };
    let (list_key, id_key) = if k.ollama_shape {
        ("models", "name")
    } else {
        ("data", "id")
    };
    let Some(items) = doc.get(list_key).and_then(Value::as_array) else {
        out.code = "SHAPE_INVALID";
        return out;
    };
    if !items
        .iter()
        .all(|i| i.get(id_key).is_some_and(Value::is_string))
    {
        out.code = "SHAPE_INVALID";
        return out;
    }
    if items.len() > MAX_MODELS {
        out.code = "TOO_MANY_MODELS";
        return out;
    }
    out.candidates = k.candidates;
    (out.identity, out.basis) = if k.candidates.len() > 1 {
        let llama = items
            .iter()
            .any(|i| i.get("owned_by").and_then(Value::as_str) == Some("llamacpp"));
        let mlx = reply.server.starts_with("BaseHTTP");
        match (llama, mlx) {
            (true, false) => ("llama-server", "fingerprint-hint"),
            (false, true) => ("mlx-lm", "fingerprint-hint"),
            _ => ("ambiguous", "none"),
        }
    } else {
        (k.candidates[0], "kind")
    };
    let tag: &'static str = if out.identity == "ambiguous" {
        "openai-compat"
    } else {
        out.identity
    };
    for (index, item) in items.iter().enumerate() {
        let id = item.get(id_key).and_then(Value::as_str).unwrap_or("");
        let mut codes = sanitize_model_id(id);
        let line = format!("  model {tag}-0 {target} {id}");
        if codes.is_empty() && !output_ok(&line) {
            codes.insert("OUTPUT_BLOCKED");
        }
        if !codes.is_empty() {
            out.models.push(Listed {
                index,
                id: None,
                label: None,
                codes,
            });
            continue;
        }
        let n = match counters.iter_mut().find(|(t, _)| *t == tag) {
            Some((_, n)) => {
                *n += 1;
                *n
            }
            None => {
                counters.push((tag, 1));
                1
            }
        };
        out.models.push(Listed {
            index,
            id: Some(id.to_owned()),
            label: Some(format!("{tag}-{n}")),
            codes,
        });
    }
    out.status = "found";
    out.code = "OK";
    out
}

/// Probes each `(kind, target)` in order (labels count on across targets of the same kind).
pub fn discover(targets: &[(String, String)], lim: &Limits) -> Vec<Probed> {
    let mut counters = Vec::new();
    targets
        .iter()
        .map(|(k, t)| probe_one(k, t, lim, &mut counters))
        .collect()
}

/// `KIND=TARGET` split; a word without `=` has no kind (and is refused).
pub fn split_target(word: &str) -> (String, String) {
    match word.split_once('=') {
        Some((k, t)) => (k.to_owned(), t.to_owned()),
        None => (String::new(), word.to_owned()),
    }
}

/// The human report: one line per target, one per model; refused entries by position and code only.
pub fn render_text(results: &[Probed]) -> String {
    let mut out = vec![
        "discovery (read only: loopback, GET only, no redirects, no credentials, bounded):"
            .to_owned(),
    ];
    for (n, r) in results.iter().enumerate() {
        let n = n + 1;
        if r.status != "found" {
            out.push(format!("target {n} ({}): {} {}", r.kind, r.status, r.code));
            continue;
        }
        let shown = if r.identity == "ambiguous" {
            r.candidates.join(", ")
        } else {
            r.identity.to_owned()
        };
        out.push(format!(
            "target {n} ({}): found {shown} [{}]",
            r.kind, r.basis
        ));
        if r.identity == "ambiguous" {
            out.push(
                "  the port is shared by these servers and nothing identified which one answered: you choose"
                    .to_owned(),
            );
        }
        let hostport = r.hostport.as_deref().unwrap_or("");
        for m in &r.models {
            match (&m.label, &m.id) {
                (Some(l), Some(id)) => out.push(format!("  model {l} {hostport} {id}")),
                _ => out.push(format!(
                    "  entry {} refused: {}",
                    m.index + 1,
                    m.codes.iter().copied().collect::<Vec<_>>().join(",")
                )),
            }
        }
    }
    out.push(
        "Nothing is written to any config. To use a model, approve it: endora-foundation models add --target KIND=TARGET --model-id ID --yes"
            .to_owned(),
    );
    out.join("\n") + "\n"
}

/// The JSON report (schema `endora-discovery-v1`), one line.
pub fn render_json(results: &[Probed]) -> String {
    let rows: Vec<Value> = results
        .iter()
        .map(|r| {
            let models: Vec<Value> = r
                .models
                .iter()
                .map(|m| {
                    json!({
                        "codes": m.codes.iter().copied().collect::<Vec<_>>(),
                        "id": m.id,
                        "index": m.index,
                        "label": m.label,
                        "proposal_ok": m.id.is_some(),
                    })
                })
                .collect();
            json!({
                "candidates": r.candidates,
                "code": r.code,
                "hostport": r.hostport,
                "identity": r.identity,
                "identity_basis": r.basis,
                "kind": r.kind,
                "models": models,
                "status": r.status,
            })
        })
        .collect();
    json!({ "results": rows, "schema": "endora-discovery-v1" }).to_string() + "\n"
}

/// Why `models add` stopped.
pub enum AddError {
    /// A rule refused it (exit 1, `refused: CODES`).
    Refused(Codes),
    /// The file was not replaced (exit 2).
    Io(&'static str),
}

fn refused(code: &'static str) -> AddError {
    AddError::Refused(Codes::from([code]))
}

/// What the owner approved on the command line.
pub struct AddRequest<'a> {
    /// The home (already passed `path_findings`).
    pub root: &'a str,
    /// `KIND=127.0.0.1:PORT`.
    pub target: &'a str,
    /// The exact model id typed.
    pub model_id: &'a str,
    /// An optional label; else `PREFIX-N`.
    pub label: Option<&'a str>,
    /// `reasoning-none`, `no-thinking`.
    pub options: &'a [String],
    /// `--yes` was given.
    pub yes: bool,
}

/// `models add`: the line added, or why not.
///
/// # Errors
/// See [`AddError`]. Nothing is read, asked or written before every check that can be made offline.
pub fn add(req: &AddRequest<'_>, uid: u32, lim: &Limits) -> Result<String, AddError> {
    if !req.yes {
        return Err(refused("APPROVAL_REQUIRED"));
    }
    let (kind, target) = split_target(req.target);
    parse_target(&target).map_err(refused)?;
    if !KINDS.iter().any(|k| k.name == kind) {
        return Err(refused("TARGET_REFUSED"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for o in req.options {
        if !MODEL_OPTIONS.contains(&o.as_str()) || seen.contains(&o.as_str()) {
            return Err(refused("CONF_MODEL_OPTION"));
        }
        seen.push(o);
    }
    let codes = sanitize_model_id(req.model_id);
    if !codes.is_empty() {
        return Err(AddError::Refused(codes));
    }
    if req.label.is_some_and(|l| !label_ok(l)) {
        return Err(refused("LABEL_REFUSED"));
    }
    let chain = home::desk_conf_chain(req.root, uid);
    if !chain.is_empty() {
        return Err(AddError::Refused(chain));
    }
    let conf = format!("{}/desk/desk.conf", req.root);
    let old = home::read_regular_bounded(Path::new(&conf), home::MAX_CONF_BYTES)
        .map_err(|_| refused("CONF_UNREADABLE"))?;
    let old = String::from_utf8(old).map_err(|_| refused("CONF_ENCODING"))?;
    let existing = read_desk_view(&old).map_err(|(code, _)| refused(code))?;
    let probed = discover(&[(kind, target.clone())], lim).remove(0);
    if probed.status != "found" {
        return Err(refused(probed.code));
    }
    let Some(listed) = probed
        .models
        .iter()
        .find(|m| m.id.as_deref() == Some(req.model_id))
    else {
        return Err(refused("MODEL_NOT_SERVED"));
    };
    let label = match req.label {
        Some(l) => l.to_owned(),
        None => {
            let auto = listed.label.as_deref().unwrap_or("openai-compat-1");
            let tag = auto.rsplit_once('-').map_or(auto, |(t, _)| t);
            let used = existing
                .models
                .iter()
                .filter_map(|m| {
                    m.label
                        .strip_prefix(tag)?
                        .strip_prefix('-')?
                        .parse::<u32>()
                        .ok()
                })
                .max()
                .unwrap_or(0);
            format!("{tag}-{}", used + 1)
        }
    };
    let mut words = vec!["model", label.as_str(), target.as_str(), req.model_id];
    words.extend(req.options.iter().map(String::as_str));
    let line = words.join(" ");
    if !output_ok(&line) {
        return Err(refused("OUTPUT_BLOCKED"));
    }
    let new = format!("{}\n{line}\n", old.trim_end_matches('\n'));
    read_desk_view(&new).map_err(|(code, _)| refused(code))?;
    let chain = home::desk_conf_chain(req.root, uid);
    if !chain.is_empty() {
        return Err(AddError::Refused(chain));
    }
    home::write_replace_atomic(Path::new(&conf), new.as_bytes()).map_err(AddError::Io)?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_loopback_literal_is_a_target() {
        assert_eq!(parse_target("127.0.0.1:11434"), Ok(11434));
        assert_eq!(parse_target("127.0.0.1:65535"), Ok(65535));
        for (t, want) in [
            ("127.0.0.1", "TARGET_FORMAT"),
            ("0.0.0.0:1", "TARGET_NOT_LOOPBACK"),
            ("localhost:1", "TARGET_NOT_LOOPBACK"),
            ("[::1]:1", "TARGET_NOT_LOOPBACK"),
            ("::1:1", "TARGET_NOT_LOOPBACK"),
            ("127.1:1", "TARGET_NOT_LOOPBACK"),
            ("127.0.0.2:1", "TARGET_NOT_LOOPBACK"),
            ("[::ffff:127.0.0.1]:1", "TARGET_NOT_LOOPBACK"),
            ("a@127.0.0.1:1", "TARGET_NOT_LOOPBACK"),
            ("127.0.0.1:0", "TARGET_PORT"),
            ("127.0.0.1:080", "TARGET_PORT"),
            ("127.0.0.1:+80", "TARGET_PORT"),
            ("127.0.0.1:65536", "TARGET_PORT"),
            ("127.0.0.1:80/x", "TARGET_PORT"),
            ("127.0.0.1: 80", "TARGET_PORT"),
        ] {
            assert_eq!(parse_target(t), Err(want), "{t}");
        }
    }

    #[test]
    fn hostile_model_ids_are_refused() {
        assert!(sanitize_model_id("library/llama3:8b-q4_K_M").is_empty());
        assert!(sanitize_model_id("org/model+v1.2").is_empty());
        let hostile = [
            "",
            "a b",
            "a\nb",
            "a\u{a0}b",
            "a#b",
            "\u{1b}[31mx",
            "a;rm",
            "a$(x)",
            "a`x`",
            "a'b",
            "a\"b",
            "a|b",
            "a<b",
            "a\\b",
            "a%b",
            "a@b",
            "a=b",
            "a,b",
            "a~b",
            "a*b",
            "a?b",
            "caf\u{e9}",
            "a\u{202e}b",
            "-flag",
            ".hidden",
            "a..b",
            "/abs",
        ];
        for id in hostile {
            assert!(!sanitize_model_id(id).is_empty(), "{id:?}");
        }
        assert!(sanitize_model_id(&"a".repeat(129)).contains("MODEL_ID_TOO_LONG"));
        assert!(
            label_ok("ollama-1")
                && !label_ok("Ollama")
                && !label_ok("1a")
                && !label_ok(&"a".repeat(33))
        );
    }

    #[test]
    fn a_status_line_is_strict() {
        assert_eq!(status_of("HTTP/1.1 200 OK"), Some(200));
        assert_eq!(status_of("HTTP/1.0 404"), Some(404));
        for bad in [
            "HTTP/2 200",
            "HTTP/1.1 20",
            "HTTP/1.1 2000",
            "HTTP/1.1 200\u{7f}",
            "http/1.1 200",
        ] {
            assert_eq!(status_of(bad), None, "{bad:?}");
        }
    }

    /// A mock that answers one connection with `reply` at once, then closes it.
    fn serve_once(reply: Vec<u8>) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b);
                let _ = s.write_all(&reply);
            }
        });
        port
    }

    /// A mock that never finishes its reply and never closes on its own: after the request it sends
    /// `trickle` one byte every `gap` and then repeats the last byte (nothing at all when `trickle` is
    /// empty: a silent server), until the returned sender is dropped. Only the client's own limits can
    /// end the exchange, so the outcome never depends on how either thread is scheduled.
    fn serve_stalled(trickle: Vec<u8>, gap: Duration) -> (u16, std::sync::mpsc::Sender<()>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (release, held) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b);
                let last = trickle.last().copied();
                let mut bytes = trickle.into_iter().chain(std::iter::from_fn(move || last));
                loop {
                    if let Some(byte) = bytes.next() {
                        if s.write_all(&[byte]).is_err() {
                            return;
                        }
                    }
                    // The wait between bytes is the release check: a drop ends it at once.
                    if !matches!(
                        held.recv_timeout(gap),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return;
                    }
                }
            }
        });
        (port, release)
    }

    fn ok_reply(server: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\n{server}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn fast() -> Limits {
        Limits {
            connect: Duration::from_millis(300),
            read: Duration::from_millis(200),
            total: Duration::from_millis(600),
            max_body: 1024,
        }
    }

    /// A 200 ms read timeout under a 30 s total budget: only the read timeout can cut a silent server.
    fn read_timeout_cuts() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            read: Duration::from_millis(200),
            total: Duration::from_secs(30),
            max_body: 1024,
        }
    }

    /// A 600 ms total budget under a 30 s read timeout: only the deadline can cut a server that keeps
    /// sending, however late a loaded runner wakes either thread (each read waits until the deadline).
    fn deadline_cuts() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            read: Duration::from_secs(30),
            total: Duration::from_millis(600),
            max_body: 1024,
        }
    }

    /// Budgets no ready loopback reply can reach, so the size and header rules decide alone.
    fn roomy() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            read: Duration::from_secs(30),
            total: Duration::from_secs(30),
            max_body: 1024,
        }
    }

    // Each case gets limits where only the limit under test can bind (a 50x margin or more) and a mock that
    // waits for the client, never a race between a server sleep and a client timeout: with the old shared
    // 200 ms read / 600 ms total, a 50 ms server sleep that overran 200 ms on a loaded macOS runner turned
    // the dribble's DEADLINE_EXCEEDED into READ_TIMEOUT (PR #52 CI, first run).
    #[test]
    fn slow_silent_and_oversized_replies_are_cut() {
        let (silent, _release_silent) = serve_stalled(Vec::new(), Duration::from_secs(1));
        let lim = read_timeout_cuts();
        let started = Instant::now();
        let e = http_get(silent, "/v1/models", &lim).err().unwrap();
        assert_eq!(e.1, "READ_TIMEOUT");
        assert!(started.elapsed() < lim.total);
        let (dribble, _release_dribble) = serve_stalled(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: a".to_vec(),
            Duration::from_millis(20),
        );
        let lim = deadline_cuts();
        let started = Instant::now();
        let e = http_get(dribble, "/v1/models", &lim).err().unwrap();
        assert_eq!(e.1, "DEADLINE_EXCEEDED");
        assert!(started.elapsed() >= lim.total);
        let chunked_big =
            serve_once(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n800\r\n".to_vec());
        let e = http_get(chunked_big, "/v1/models", &roomy()).err().unwrap();
        assert_eq!(e.1, "BODY_TOO_LARGE");
        let streamed = serve_once([b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), vec![b'x'; 4000]].concat());
        let e = http_get(streamed, "/v1/models", &roomy()).err().unwrap();
        assert_eq!(e.1, "BODY_TOO_LARGE");
        let ok = serve_once(
            b"HTTP/1.1 200 OK\r\nServer: BaseHTTP/0.6\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_vec(),
        );
        let r = http_get(ok, "/v1/models", &roomy()).ok().unwrap();
        assert_eq!(r.body, b"{}");
        assert_eq!(r.server, "BaseHTTP/0.6");
        let dup = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        );
        assert_eq!(
            http_get(dup, "/", &roomy()).err().unwrap().1,
            "HEADER_INVALID"
        );
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert_eq!(
            http_get(port, "/", &roomy()).err().unwrap().1,
            "CONNECT_FAILED"
        );
    }

    #[test]
    fn port_8080_names_both_candidates_unless_a_fingerprint_hints() {
        let lim = fast();
        let both = serve_once(ok_reply("", r#"{"data":[{"id":"m"}]}"#));
        let r = discover(
            &[("llama-or-mlx".into(), format!("127.0.0.1:{both}"))],
            &lim,
        );
        assert_eq!(r[0].identity, "ambiguous");
        assert_eq!(r[0].models[0].label.as_deref(), Some("openai-compat-1"));
        let mlx = serve_once(ok_reply(
            "Server: BaseHTTP/0.6 Python\r\n",
            r#"{"data":[{"id":"m"}]}"#,
        ));
        let r = discover(&[("llama-or-mlx".into(), format!("127.0.0.1:{mlx}"))], &lim);
        assert_eq!((r[0].identity, r[0].basis), ("mlx-lm", "fingerprint-hint"));
        let conflict = serve_once(ok_reply(
            "Server: BaseHTTP/0.6\r\n",
            r#"{"data":[{"id":"m","owned_by":"llamacpp"}]}"#,
        ));
        let r = discover(
            &[("llama-or-mlx".into(), format!("127.0.0.1:{conflict}"))],
            &lim,
        );
        assert_eq!(r[0].identity, "ambiguous");
    }
}
