//! The Desk's config file: one setting per line, `#` starts a comment, nothing unknown is skipped.
//!
//! Lines: `snapshot PATH`, `db PATH`, `listen HOST:PORT`, `model LABEL HOST:PORT MODEL [OPTION ...]`,
//! `advisor shadow|visible`, `validated LABEL`, `allow-login LOGIN`, `stale-seconds N`,
//! `poll-seconds N`, and `envelope-dir PATH` (work #247: the directory holding the envelope check's
//! two exported files, read-only; at most once, absolute, no NUL; absent means host health is
//! unconfigured). Words are split on whitespace and `#` starts a comment, so neither can be part of
//! a path: a directory whose path holds one cannot be configured. An `envelope-dir` mistake is
//! reported with its line number only, never the path.

use std::path::PathBuf;

use crate::model_http::OpenAiCompat;
use crate::ports::AdvisoryModel;

/// Whether advisories are shown as the main word on a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorMode {
    /// Stored, and shown only collapsed under "unvalidated advisory (shadow)".
    Shadow,
    /// An advisory by an arm named in `validated` is shown as the advisory panel; an arm that is
    /// not validated still stays in shadow.
    Visible,
}

/// One model arm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSpec {
    /// The name shown with each advisory.
    pub label: String,
    /// `HOST:PORT`, loopback only.
    pub hostport: String,
    /// The model id the server is asked for.
    pub model: String,
    /// Send `reasoning_effort: "none"`.
    pub reasoning_none: bool,
    /// Send `enable_thinking: false`.
    pub no_thinking: bool,
}

/// The whole config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Core's `snapshot-file`.
    pub snapshot: PathBuf,
    /// The Desk's own database.
    pub db: PathBuf,
    /// Where to listen (`HOST:PORT`).
    pub listen: String,
    /// Model arms, in order of preference.
    pub models: Vec<ModelSpec>,
    /// Shadow (default) or visible.
    pub mode: AdvisorMode,
    /// Arms whose advisories may be shown as cleared once the mode is visible.
    pub validated: Vec<String>,
    /// Tailnet logins allowed to read (empty: no login check).
    pub allow_logins: Vec<String>,
    /// A snapshot older than this is shown stale, and not advised on.
    pub stale_seconds: i64,
    /// The advisor's tick.
    pub poll_seconds: u64,
    /// The envelope check's export directory (`envelope-dir PATH`); `None`: host health unconfigured.
    pub envelope_dir: Option<PathBuf>,
}

/// Reads the config text.
///
/// # Errors
/// A sentence naming the line (or the missing setting).
pub fn parse_config(text: &str) -> Result<Config, String> {
    let mut snapshot = None;
    let mut db = None;
    let mut listen = None;
    let mut models: Vec<ModelSpec> = Vec::new();
    let mut mode = None;
    let mut validated: Vec<String> = Vec::new();
    let mut allow_logins: Vec<String> = Vec::new();
    let mut stale = None;
    let mut poll = None;
    let mut envelope_dir: Option<PathBuf> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = |m: &str| format!("config line {}: {m}", n + 1);
        let t: Vec<&str> = line.split_whitespace().collect();
        fn once<T>(
            slot: &Option<T>,
            what: &str,
            at: &dyn Fn(&str) -> String,
        ) -> Result<(), String> {
            if slot.is_some() {
                return Err(at(&format!("`{what}` is given twice")));
            }
            Ok(())
        }
        match (t[0], t.len()) {
            ("snapshot", 2) => {
                once(&snapshot, "snapshot", &at)?;
                snapshot = Some(PathBuf::from(t[1]));
            }
            ("db", 2) => {
                once(&db, "db", &at)?;
                db = Some(PathBuf::from(t[1]));
            }
            ("listen", 2) => {
                once(&listen, "listen", &at)?;
                listen = Some(t[1].to_owned());
            }
            ("model", 4..=6) => {
                if models.iter().any(|m| m.label == t[1]) {
                    return Err(at(&format!("model `{}` is given twice", t[1])));
                }
                let (mut reasoning_none, mut no_thinking) = (false, false);
                for option in &t[4..] {
                    let flag = match *option {
                        "reasoning-none" => &mut reasoning_none,
                        "no-thinking" => &mut no_thinking,
                        other => return Err(at(&format!("unknown model option `{other}`"))),
                    };
                    if *flag {
                        return Err(at(&format!("model option `{option}` is given twice")));
                    }
                    *flag = true;
                }
                OpenAiCompat::new(t[1], t[2], t[3], reasoning_none).map_err(|e| at(&e))?;
                models.push(ModelSpec {
                    label: t[1].to_owned(),
                    hostport: t[2].to_owned(),
                    model: t[3].to_owned(),
                    reasoning_none,
                    no_thinking,
                });
            }
            ("advisor", 2) => {
                once(&mode, "advisor", &at)?;
                mode = Some(match t[1] {
                    "shadow" => AdvisorMode::Shadow,
                    "visible" => AdvisorMode::Visible,
                    other => {
                        return Err(at(&format!(
                            "advisor is `shadow` or `visible`, not `{other}`"
                        )));
                    }
                });
            }
            ("validated", 2) => validated.push(t[1].to_owned()),
            ("allow-login", 2) => allow_logins.push(t[1].to_owned()),
            ("stale-seconds", 2) => {
                once(&stale, "stale-seconds", &at)?;
                stale = Some(
                    t[1].parse::<i64>()
                        .ok()
                        .filter(|v| *v > 0)
                        .ok_or_else(|| at("stale-seconds is a number from 1"))?,
                );
            }
            ("poll-seconds", 2) => {
                once(&poll, "poll-seconds", &at)?;
                poll = Some(
                    t[1].parse::<u64>()
                        .ok()
                        .filter(|v| *v > 0)
                        .ok_or_else(|| at("poll-seconds is a number from 1"))?,
                );
            }
            ("envelope-dir", 2) => {
                once(&envelope_dir, "envelope-dir", &at)?;
                let dir = std::path::Path::new(t[1]);
                if !dir.is_absolute() || t[1].contains('\0') {
                    return Err(at("envelope-dir must be an absolute path"));
                }
                envelope_dir = Some(dir.to_path_buf());
            }
            (other, _) => {
                return Err(at(&format!(
                    "cannot read `{other}` with {} word(s)",
                    t.len() - 1
                )));
            }
        }
    }
    if let Some(ghost) = validated
        .iter()
        .find(|v| !models.iter().any(|m| &m.label == *v))
    {
        return Err(format!("`validated {ghost}` names no `model {ghost}` line"));
    }
    Ok(Config {
        snapshot: snapshot.ok_or("config: `snapshot PATH` is required")?,
        db: db.ok_or("config: `db PATH` is required")?,
        listen: listen.unwrap_or_else(|| "127.0.0.1:8794".to_owned()),
        models,
        mode: mode.unwrap_or(AdvisorMode::Shadow),
        validated,
        allow_logins,
        stale_seconds: stale.unwrap_or(600),
        poll_seconds: poll.unwrap_or(30),
        envelope_dir,
    })
}

impl Config {
    /// The model arms as clients (the config already proved each endpoint is loopback).
    ///
    /// # Errors
    /// A sentence when an endpoint is not loopback.
    pub fn arms(&self) -> Result<Vec<Box<dyn AdvisoryModel>>, String> {
        self.models
            .iter()
            .map(|m| {
                OpenAiCompat::new(&m.label, &m.hostport, &m.model, m.reasoning_none)
                    .map(|c| Box::new(c.with_no_thinking(m.no_thinking)) as Box<dyn AdvisoryModel>)
            })
            .collect()
    }
}

/// Resolves the listen address and checks it: every resolved socket address must be loopback. The
/// returned addresses are exactly the ones validated, so the caller binds them directly and the
/// string is never resolved a second time. There is no way to lift the rule: the Desk is reached
/// through a proxy on this host, never directly.
///
/// # Errors
/// A sentence when the address is not `HOST:PORT`, does not resolve, or any of its resolved
/// addresses is not loopback.
pub fn resolve_listen(addr: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("listen `{addr}` must be HOST:PORT"))?;
    if port.parse::<u16>().is_err() || host.is_empty() {
        return Err(format!("listen `{addr}` must be HOST:PORT"));
    }
    let resolved: Vec<std::net::SocketAddr> = addr
        .to_socket_addrs()
        .map_err(|_| format!("listen `{addr}` does not resolve"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("listen `{addr}` does not resolve"));
    }
    if resolved.iter().any(|a| !a.ip().is_loopback()) {
        return Err(format!(
            "listen `{addr}` is not a loopback address: the Desk is reached through a proxy on this host, never directly"
        ));
    }
    Ok(resolved)
}
