//! `endora-foundation doctor` (work #311, Slice 9a): a read-only, deterministic check of an
//! `ENDORA_HOME`. It makes no change of any kind (no create, chmod, rename, repair, write or lock),
//! never opens the owner token (it is only `lstat`ed), never prints an absolute path, a file's text
//! or a model id, and works before `init` (it never opens Core's database: it reads its header).
//!
//! Exit 0 when no check failed (warnings allowed), 1 on any failure (or any warning with
//! `--strict`). The check ids and their order are stable API (schema `endora-doctor-v1`).
//!
//! The Desk's config is checked by the installed Desk itself (`bin/endora-desk --check-config FILE
//! --json`, fixed argv, empty environment, no stdin, bounded time and output, run only when `bin/`
//! and the binary are owner-only), so this crate carries no copy of the Desk's grammar and never
//! depends on the Desk (ADR 0155). Without an installed Desk a structural reader stands in and the
//! warning `DESK_BINARY_ABSENT` says so.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::home::{
    self, CONF, Codes, DB, DESKDB, LAYOUT_ALL, LAYOUT_REQUIRED, Platform, TOKEN, UNIT_FILE,
    conf_lines, contained_codes, file_codes, path_findings, path_shape_ok, read_desk_view,
    symlink_findings,
};
use crate::models::{self, Limits};
use crate::units;

/// The schema name of the JSON report.
pub const SCHEMA: &str = "endora-doctor-v1";

/// The check ids, in their fixed order.
pub const IDS: [&str; 17] = [
    "home.path",
    "home.ancestors",
    "home.root",
    "home.layout",
    "home.tree",
    "core.token",
    "core.config",
    "desk.config",
    "cross.snapshot",
    "cross.paths",
    "desk.listen",
    "core.db",
    "core.holders",
    "desk.db",
    "models.live",
    "service.units",
    "quarantine",
];

const OK_CODES: [&str; 3] = ["OK", "NO_MODELS_CONFIGURED", "MODEL_ENDPOINT_UP"];
const WARN_CODES: [&str; 19] = [
    "TOKEN_MISSING_PREINIT",
    "DB_ABSENT_PREINIT",
    "DESKDB_ABSENT_PREINIT",
    "DB_OLDER",
    "DESKDB_OLDER",
    "DESKDB_NO_SCHEMA",
    "DB_HARDLINK",
    "FS_UNKNOWN",
    "ROOT_READABLE_BY_OTHERS",
    "ANCESTOR_WRITABLE",
    "LISTEN_NAME_NOT_RESOLVED",
    "CORE_SNAPSHOT_DUPLICATE",
    "NOTICE_OUTSIDE_HOME",
    "MODEL_UNREACHABLE",
    "LIVENESS_127_ONLY",
    "QUARANTINE_PRESENT",
    "DESK_OWNER_LINES_PRESENT",
    "DESK_BINARY_ABSENT",
    "BIN_NAME_UNSAFE",
];

/// The one-sentence explanations shown under a warning or a failure (no path, no file text).
const EXPLAIN: [(&str, &str); 16] = [
    (
        "QUARANTINE_PRESENT",
        "Gatekeeper may block these binaries because the download carries the quarantine attribute. Endora never removes it. Verify the release checksum, then decide yourself.",
    ),
    (
        "TOKEN_MISSING_PREINIT",
        "No owner token yet: run endora-foundation init once. The token cannot be replaced later.",
    ),
    (
        "TOKEN_MODE",
        "The owner token file must be mode 0600 (or 0400), readable by you alone.",
    ),
    (
        "SNAPSHOT_MISMATCH",
        "Core writes one snapshot path and the Desk reads another: they must be the same file.",
    ),
    (
        "SNAPSHOT_KEYWORD_SWAPPED",
        "Core's line is `snapshot-file PATH`; the Desk's line is `snapshot PATH`.",
    ),
    (
        "LISTEN_NOT_LOOPBACK",
        "The Desk refuses any listen address that is not loopback.",
    ),
    ("DIR_MODE", "Data and token directories must be mode 0700."),
    (
        "FS_REMOTE",
        "The holder lease needs one host and one local file system.",
    ),
    (
        "FS_UNKNOWN",
        "Could not tell which file system holds the data directory.",
    ),
    (
        "LIVENESS_127_ONLY",
        "Only the exact address 127.0.0.1 is probed by this check.",
    ),
    (
        "DESK_BINARY_ABSENT",
        "endora-desk is not in bin yet, so its own config check could not run. Place it, then run doctor again.",
    ),
    (
        "BIN_NAME_UNSAFE",
        "A file in bin has a name that is not plain text. It was not examined and its name is not shown.",
    ),
    (
        "SNAPSHOT_PATH_UNSAFE",
        "A configured snapshot path has a dot segment, a double slash or a symbolic link.",
    ),
    (
        "DESK_DB_PATH_UNSAFE",
        "The Desk database path has a dot segment, a double slash or a symbolic link.",
    ),
    (
        "UNIT_FILE_MODE",
        "A rendered service unit must be readable and writable by you alone (0600 or 0400).",
    ),
    (
        "UNIT_HOME_MISMATCH",
        "A rendered service unit points at a different ENDORA_HOME than the one being checked.",
    ),
];

/// The Desk's own database schema this doctor knows (`app/desk` `store.rs`; the integration tests
/// create a `desk.db` through the real Desk store and require a pass, so a bump fails loudly).
const DESK_SCHEMA: u64 = 1;
const MAX_TREE_ENTRIES: usize = 5000;
const MAX_CHECK_OUTPUT: u64 = 65_536;
const REMOTE_FS: [&str; 23] = [
    "nfs",
    "nfs4",
    "cifs",
    "smb",
    "smb2",
    "smb3",
    "smbfs",
    "9p",
    "virtiofs",
    "vboxsf",
    "afs",
    "afpfs",
    "ceph",
    "glusterfs",
    "lustre",
    "ncpfs",
    "webdav",
    "vmhgfs",
    "prl_fs",
    "osxfs",
    "sshfs",
    "davfs",
    "gvfs",
];

/// What doctor needs besides the home.
pub struct Options {
    /// Probe each `127.0.0.1` model line once (`--check-models`).
    pub check_models: bool,
    /// The platform (quarantine and the mount table differ).
    pub platform: Platform,
    /// The effective user id that must own everything.
    pub uid: u32,
    /// How long the Desk's config check may take.
    pub desk_timeout: Duration,
    /// The model probe bounds.
    pub limits: Limits,
}

/// A check's outcome.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Nothing wrong.
    Pass,
    /// Worth reading, not a failure.
    Warn,
    /// Wrong.
    Fail,
    /// Not run (the code says why).
    Skipped,
}

impl Status {
    const fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

/// One quarantine report entry (macOS): a plain-text file name, the flags and a sanitized agent.
pub struct Quarantine {
    file: String,
    quarantined: bool,
    flags: String,
    agent: String,
}

/// Extra integers and short enums a check may carry. Never a path, never file text.
pub enum Detail {
    /// The line a config was refused at.
    Line(usize),
    /// A schema version found against the one expected.
    Schema {
        /// What this build writes.
        expected: u64,
        /// What the file holds.
        found: u64,
    },
    /// The quarantine report.
    Files(Vec<Quarantine>),
}

/// One check.
pub struct Check {
    /// The stable id.
    pub id: &'static str,
    /// The outcome.
    pub status: Status,
    /// The fixed codes (sorted).
    pub codes: Vec<&'static str>,
    /// Extra integers, when there are some.
    pub detail: Option<Detail>,
}

fn check(id: &'static str, codes: Codes, detail: Option<Detail>) -> Check {
    let mut codes: Vec<&'static str> = codes.into_iter().collect();
    if codes.is_empty() {
        codes.push("OK");
    }
    let status = if codes.iter().all(|c| OK_CODES.contains(c)) {
        Status::Pass
    } else if codes
        .iter()
        .all(|c| OK_CODES.contains(c) || WARN_CODES.contains(c))
    {
        Status::Warn
    } else {
        Status::Fail
    };
    Check {
        id,
        status,
        codes,
        detail,
    }
}

fn skipped(id: &'static str, why: &'static str) -> Check {
    Check {
        id,
        status: Status::Skipped,
        codes: vec![why],
        detail: None,
    }
}

/// The whole report.
pub struct Report {
    /// Every check, in [`IDS`] order.
    pub checks: Vec<Check>,
}

impl Report {
    fn count(&self, s: Status) -> usize {
        self.checks.iter().filter(|c| c.status == s).count()
    }
    /// `fail`, `warn` or `pass`.
    pub fn status(&self) -> Status {
        if self.count(Status::Fail) > 0 {
            Status::Fail
        } else if self.count(Status::Warn) > 0 {
            Status::Warn
        } else {
            Status::Pass
        }
    }
    fn finish(mut self, why: &'static str) -> Self {
        for id in IDS {
            if !self.checks.iter().any(|c| c.id == id) {
                self.checks.push(skipped(id, why));
            }
        }
        self.checks
            .sort_by_key(|c| IDS.iter().position(|i| *i == c.id));
        self
    }

    /// One JSON line, keys sorted, ASCII only.
    pub fn json(&self) -> String {
        let checks: Vec<String> = self
            .checks
            .iter()
            .map(|c| {
                let codes: Vec<String> = c.codes.iter().map(|x| format!("\"{x}\"")).collect();
                let detail = match &c.detail {
                    None => String::new(),
                    Some(Detail::Line(n)) => format!(",\"detail\":{{\"line\":{n}}}"),
                    Some(Detail::Schema { expected, found }) => {
                        format!(",\"detail\":{{\"expected\":{expected},\"found\":{found}}}")
                    }
                    Some(Detail::Files(files)) => {
                        let rows: Vec<String> = files
                            .iter()
                            .map(|q| {
                                if q.quarantined {
                                    format!(
                                        "{{\"agent\":\"{}\",\"file\":\"{}\",\"flags\":\"{}\",\"quarantined\":true}}",
                                        q.agent, q.file, q.flags
                                    )
                                } else {
                                    format!("{{\"file\":\"{}\",\"quarantined\":false}}", q.file)
                                }
                            })
                            .collect();
                        format!(",\"detail\":{{\"files\":[{}]}}", rows.join(","))
                    }
                };
                format!(
                    "{{\"codes\":[{}]{detail},\"id\":\"{}\",\"status\":\"{}\"}}",
                    codes.join(","),
                    c.id,
                    c.status.word()
                )
            })
            .collect();
        format!(
            "{{\"checks\":[{}],\"counts\":{{\"fail\":{},\"pass\":{},\"skipped\":{},\"warn\":{}}},\"schema\":\"{SCHEMA}\",\"status\":\"{}\"}}\n",
            checks.join(","),
            self.count(Status::Fail),
            self.count(Status::Pass),
            self.count(Status::Skipped),
            self.count(Status::Warn),
            self.status().word()
        )
    }

    /// The human summary: a header line, one line per check, an explanation under a warning or
    /// failure that has one.
    pub fn text(&self) -> String {
        let mut out = vec![format!(
            "doctor: {} ({} fail, {} warn, {} pass, {} skipped)",
            self.status().word().to_uppercase(),
            self.count(Status::Fail),
            self.count(Status::Warn),
            self.count(Status::Pass),
            self.count(Status::Skipped)
        )];
        for c in &self.checks {
            out.push(format!(
                "[{}] {}  {}",
                c.status.word().to_uppercase(),
                c.id,
                c.codes.join(",")
            ));
            if matches!(c.status, Status::Warn | Status::Fail) {
                for code in &c.codes {
                    if let Some((_, why)) = EXPLAIN.iter().find(|(k, _)| k == code) {
                        out.push(format!("      {why}"));
                    }
                }
            }
        }
        out.join("\n") + "\n"
    }
}

fn mode_of(m: &fs::Metadata) -> u32 {
    m.permissions().mode() & 0o7777
}

fn walk_tree(root: &str) -> Codes {
    let mut f = Codes::new();
    let mut count = 0usize;
    let mut stack = vec![std::path::PathBuf::from(root)];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            f.insert("TREE_UNREADABLE");
            continue;
        };
        let mut entries: Vec<_> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            count += 1;
            if count > MAX_TREE_ENTRIES {
                f.insert("TREE_TOO_LARGE");
                return f;
            }
            match fs::symlink_metadata(&p) {
                Err(_) => {
                    f.insert("TREE_UNREADABLE");
                }
                Ok(m) if m.file_type().is_symlink() => {
                    f.insert("TREE_SYMLINK");
                }
                Ok(m) if m.is_dir() => stack.push(p),
                Ok(m) if !m.is_file() => {
                    f.insert("TREE_SPECIAL");
                }
                Ok(_) => {}
            }
        }
    }
    f
}

/// Reads at most the first `n` bytes of a regular file, never through a link: it must be a regular
/// file by `lstat`, and the file opened must be that same file (device and inode).
fn read_head(path: &Path, n: u64) -> Option<Vec<u8>> {
    let before = fs::symlink_metadata(path).ok()?;
    if !before.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let now = file.metadata().ok()?;
    if !now.is_file() || now.ino() != before.ino() || now.dev() != before.dev() {
        return None;
    }
    let mut b = Vec::new();
    file.take(n).read_to_end(&mut b).ok()?;
    Some(b)
}

/// What doctor reads from Core's config: the snapshot and notice paths, how many `snapshot-file`
/// lines there are, and whether a line Core would refuse is there.
struct CoreView {
    snapshot_file: Option<String>,
    snapshot_lines: usize,
    notice_file: Option<String>,
}

/// Core's config grammar as far as doctor cross-checks it: every keyword `read_config` in
/// `main.rs` knows, with its arity, left opaque (a unit test below fails when `read_config` gains a
/// keyword this list lacks). Doctor never runs the full reader: it would resolve a
/// `diagnosis-model` host name and open directories outside the home.
fn read_core_view(text: &str) -> Result<CoreView, (&'static str, usize)> {
    let mut v = CoreView {
        snapshot_file: None,
        snapshot_lines: 0,
        notice_file: None,
    };
    for (n, t) in conf_lines(text) {
        let ok = match t[0] {
            "probe" if t.len() >= 5 => {
                if !matches!(t[2], "tcp" | "http" | "command") {
                    return Err(("CONF_PROBE_KIND", n));
                }
                if t[t.len() - 1].parse::<u64>().is_err() {
                    return Err(("CONF_NUMBER", n));
                }
                true
            }
            "action" => t.len() >= 4,
            "registry-host"
            | "registry-image"
            | "registry-pages"
            | "registry-pages-max-age"
            | "task-receipts"
            | "task-receipts-max-age"
            | "claude-credential"
            | "claude-arg" => t.len() == 2,
            "task-profile" => t.len() == 3,
            "adapter" => true,
            "adapter-image" => t.len() == 2 && !t[1].starts_with('-'),
            "probe-env" => t.len() >= 2,
            "git" => t.len() >= 5 && t[3] == "--",
            "claude-code" => t.len() == 5 || t.len() == 6,
            "diagnosis-model" => t.len() == 4 && t[1] == "ollama",
            // The lines of Slices 7b to 8d: arity and the one fixed word only, the values stay
            // opaque (the Core reader judges them when it starts).
            "responsibilities" | "pairing" => t.len() == 2 && t[1] == "on",
            "pairing-listen" => t.len() == 2,
            "responsibility-node" => {
                t.len() == 2 && matches!(t[1], "node-primary" | "node-watchdog")
            }
            "responsibility-source" => t.len() == 4,
            // Slice 7h: the three home-automation lines, one value each, opaque here.
            "home-automation-url" | "home-automation-token-file" | "home-automation-policy" => {
                t.len() == 2
            }
            "notice-file" if t.len() == 2 => {
                v.notice_file = Some(t[1].to_owned());
                true
            }
            "snapshot-file" if t.len() == 2 => {
                v.snapshot_file = Some(t[1].to_owned());
                v.snapshot_lines += 1;
                true
            }
            _ => false,
        };
        if !ok {
            return Err(("CONF_UNKNOWN_LINE", n));
        }
    }
    Ok(v)
}

/// The Desk config values doctor cross-checks, from the Desk itself or the structural reader.
struct DeskConf {
    snapshot: String,
    db: String,
    listen: String,
    envelope_dir: Option<String>,
    owner_lines: bool,
    models: Vec<String>,
}

/// The codes the Desk's own check may answer with that doctor shows; any other well-formed `CONF_`
/// code is shown as `CONF_INVALID` (a code is never copied from a process's output).
const DESK_CODES: [&str; 23] = [
    "CONF_DUPLICATE",
    "CONF_UNKNOWN_LINE",
    "CONF_ADVISOR_VALUE",
    "CONF_NUMBER",
    "CONF_ENVELOPE_PATH",
    "CONF_MODEL_ENDPOINT",
    "CONF_MODEL_OPTION",
    "CONF_VALIDATED_GHOST",
    "CONF_REQUIRED_MISSING",
    "CONF_LISTEN_NOT_LOOPBACK",
    "CONF_LISTEN_FORMAT",
    "CONF_LISTEN_UNRESOLVED",
    "CONF_ENCODING",
    "CONF_UNREADABLE",
    "CONF_INVALID",
    "CONF_OWNER_SUBMIT",
    "CONF_OWNER_LOGIN",
    "CONF_OWNER_ORIGIN",
    "CONF_OWNER_PROFILE",
    "CONF_OWNER_INBOX",
    "CONF_OWNER_SPOOL",
    "CONF_OWNER_RECEIPTS",
    "CONF_OWNER_INCOMPLETE",
];

enum DeskVerdict {
    Ok(DeskConf),
    Refused(&'static str, Option<usize>),
    Problem(&'static str),
}

/// Runs `bin/endora-desk --check-config CONF --json`: only when `bin/` is a real 0700 directory you
/// own and the binary a regular file you own, executable by you and writable by nobody else, with
/// no symbolic link anywhere on its path. Fixed argv, empty environment, no stdin, `/` as the
/// working directory, a time bound and a 64 KiB output bound.
fn desk_check_config(home: &str, uid: u32, timeout: Duration) -> DeskVerdict {
    let bin_dir = format!("{home}/bin");
    let binary = format!("{bin_dir}/endora-desk");
    let conf = format!("{home}/desk/desk.conf");
    let meta = match fs::symlink_metadata(&binary) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return DeskVerdict::Problem("DESK_BINARY_ABSENT");
        }
        Err(_) => return DeskVerdict::Problem("DESK_BINARY_UNSAFE"),
    };
    let bin_dir_ok = home::dir_codes(Path::new(&bin_dir), uid).is_some_and(|c| c.is_empty());
    let mode = mode_of(&meta);
    if !meta.is_file()
        || meta.uid() != uid
        || mode & 0o6022 != 0
        || mode & 0o100 == 0
        || !bin_dir_ok
        || !symlink_findings(&binary).is_empty()
    {
        return DeskVerdict::Problem("DESK_BINARY_UNSAFE");
    }
    let child = Command::new(&binary)
        .args(["--check-config", conf.as_str(), "--json"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return DeskVerdict::Problem("DESK_BINARY_OUTPUT_INVALID");
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return DeskVerdict::Problem("DESK_BINARY_OUTPUT_INVALID");
    };
    // The output is read on its own thread and handed over through a channel, so a process that
    // leaves a child holding the pipe open cannot hold doctor past the time bound either.
    let (send, recv) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(MAX_CHECK_OUTPUT + 1).read_to_end(&mut out);
        let _ = send.send(out);
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if started.elapsed() < timeout => std::thread::sleep(Duration::from_millis(5)),
            _ => break None,
        }
    };
    let out = status.and_then(|_| {
        recv.recv_timeout(timeout.saturating_sub(started.elapsed()))
            .ok()
    });
    let (Some(status), Some(out)) = (status, out) else {
        let _ = child.kill();
        let _ = child.wait();
        return DeskVerdict::Problem("DESK_BINARY_TIMEOUT");
    };
    parse_desk_answer(&out, status.code())
}

/// Reads the Desk's answer strictly: ASCII, one JSON object of schema `desk-config-v1`, exact
/// types, and an exit code that agrees with it. Anything else is `DESK_BINARY_OUTPUT_INVALID`.
fn parse_desk_answer(out: &[u8], code: Option<i32>) -> DeskVerdict {
    use serde_json::Value;
    let invalid = DeskVerdict::Problem("DESK_BINARY_OUTPUT_INVALID");
    if out.len() as u64 > MAX_CHECK_OUTPUT || !out.is_ascii() {
        return invalid;
    }
    let Ok(Value::Object(doc)) = serde_json::from_slice::<Value>(out) else {
        return invalid;
    };
    if doc.get("schema").and_then(Value::as_str) != Some("desk-config-v1") {
        return invalid;
    }
    let text = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_owned);
    match (code, doc.get("ok").and_then(Value::as_bool)) {
        (Some(0), Some(true)) => {
            let (Some(snapshot), Some(db), Some(listen)) =
                (text("snapshot"), text("db"), text("listen"))
            else {
                return invalid;
            };
            let count_ok = doc.get("model_count").is_some_and(Value::is_u64);
            let Some(owner_lines) = doc.get("owner_lines").and_then(Value::as_bool) else {
                return invalid;
            };
            let envelope_dir = match doc.get("envelope_dir") {
                Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                _ => return invalid,
            };
            if !count_ok {
                return invalid;
            }
            DeskVerdict::Ok(DeskConf {
                snapshot,
                db,
                listen,
                envelope_dir,
                owner_lines,
                models: Vec::new(),
            })
        }
        (Some(1), Some(false)) => {
            let Some(c) = text("code") else {
                return invalid;
            };
            let shaped = c.strip_prefix("CONF_").is_some_and(|r| {
                (1..=40).contains(&r.len())
                    && r.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            });
            let line = match doc.get("line") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64().filter(|n| *n >= 1) {
                    Some(n) => usize::try_from(n).ok(),
                    None => return invalid,
                },
            };
            if !shaped {
                return invalid;
            }
            let known = DESK_CODES.iter().find(|k| **k == c).copied();
            DeskVerdict::Refused(known.unwrap_or("CONF_INVALID"), line)
        }
        _ => invalid,
    }
}

/// The Desk's listen address as its `resolve_listen` accepts it, judged offline: `127.0.0.1:P`,
/// `[::1]:P` and the bare `::1:P` are loopback; a bracket anywhere else, a missing host or a port
/// that is not a `u16` is a format error; `localhost` is a warning (not resolved here).
fn listen_findings(addr: &str) -> Codes {
    let mut f = Codes::new();
    let Some((host, port)) = addr.rsplit_once(':') else {
        f.insert("LISTEN_FORMAT");
        return f;
    };
    if host.is_empty() || port.parse::<u16>().is_err() {
        f.insert("LISTEN_FORMAT");
        return f;
    }
    let ip = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        match inner.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => std::net::IpAddr::V6(ip),
            Err(_) => {
                f.insert("LISTEN_FORMAT");
                return f;
            }
        }
    } else if host.contains('[') || host.contains(']') {
        f.insert("LISTEN_FORMAT");
        return f;
    } else if host.eq_ignore_ascii_case("localhost") {
        f.insert("LISTEN_NAME_NOT_RESOLVED");
        return f;
    } else {
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                f.insert("LISTEN_NOT_LOOPBACK");
                return f;
            }
        }
    };
    if !ip.is_loopback() {
        f.insert("LISTEN_NOT_LOOPBACK");
    }
    f
}

fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(mount point, file system type)` from Linux `/proc/self/mountinfo`.
fn parse_mountinfo(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let dash = fields.iter().skip(5).position(|f| *f == "-")? + 5;
            let fstype = fields.get(dash + 1)?;
            Some((unescape_mount(fields.get(4)?), (*fstype).to_owned()))
        })
        .collect()
}

/// `(mount point, file system type)` from macOS `/sbin/mount` output (`dev on /path (type, ...)`).
fn parse_mount_output(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once(" on /")?;
            let open = rest.rfind(" (")?;
            let point = format!("/{}", &rest[..open]);
            let inner = rest[open + 2..].trim_end().strip_suffix(')')?;
            let fstype = inner.split(',').next()?.trim();
            let ok = !fstype.is_empty()
                && fstype
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b));
            ok.then(|| (point, fstype.to_owned()))
        })
        .collect()
}

/// The file system type of the longest mount point that holds `path`.
fn fstype_for(path: &str, mounts: &[(String, String)]) -> Option<String> {
    mounts
        .iter()
        .filter(|(point, _)| {
            let base = point.trim_end_matches('/');
            path == point || path.starts_with(&format!("{base}/"))
        })
        .max_by_key(|(point, _)| point.trim_end_matches('/').len())
        .map(|(_, t)| t.clone())
}

fn mount_table(platform: Platform) -> Option<Vec<(String, String)>> {
    match platform {
        Platform::Linux => {
            let bytes =
                home::read_regular_bounded(Path::new("/proc/self/mountinfo"), 1 << 20).ok()?;
            Some(parse_mountinfo(&String::from_utf8_lossy(&bytes)))
        }
        Platform::Macos => {
            let out = Command::new("/sbin/mount")
                .env_clear()
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            Some(parse_mount_output(&String::from_utf8_lossy(&out.stdout)))
        }
    }
}

/// `xattr -p com.apple.quarantine PATH` and nothing else (no shell, empty environment). Endora
/// reports the attribute and never removes or changes it.
fn read_quarantine(path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/xattr")
        .arg("-p")
        .arg("com.apple.quarantine")
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn quarantine_entry(file: String, value: Option<String>) -> Quarantine {
    let Some(v) = value else {
        return Quarantine {
            file,
            quarantined: false,
            flags: String::new(),
            agent: String::new(),
        };
    };
    let parts: Vec<&str> = v.splitn(4, ';').collect();
    let (mut flags, mut agent) = ("?".to_owned(), "?".to_owned());
    if parts.len() == 4
        && parts[0].len() == 4
        && parts[0].bytes().all(|b| b.is_ascii_hexdigit())
        && (1..=16).contains(&parts[1].len())
        && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
        && parts[2].len() <= 64
    {
        flags = parts[0].to_ascii_lowercase();
        let a = parts[2];
        if a.len() <= 32
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
        {
            a.clone_into(&mut agent);
        }
    }
    Quarantine {
        file,
        quarantined: true,
        flags,
        agent,
    }
}

fn desk_db_codes(path: &Path, mode: u32, f: &mut Codes) -> Option<Detail> {
    if mode & 0o400 == 0 {
        return None; // no owner read bit: DESKDB_MODE already says so
    }
    match read_head(path, 16) {
        Some(h) if h == b"SQLite format 3\0" => {}
        _ => {
            f.insert("DESKDB_NOT_SQLITE");
            return None;
        }
    }
    let uri = format!("file:{}?mode=ro&immutable=1", path.display());
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        | rusqlite::OpenFlags::SQLITE_OPEN_URI
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = rusqlite::Connection::open_with_flags(uri, flags) else {
        f.insert("DESKDB_NOT_SQLITE");
        return None;
    };
    let got: Result<rusqlite::types::Value, rusqlite::Error> =
        conn.query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| {
            r.get(0)
        });
    let text = match got {
        Ok(rusqlite::types::Value::Text(s)) => s,
        Ok(rusqlite::types::Value::Integer(n)) => n.to_string(),
        Ok(_) => {
            f.insert("DESKDB_SCHEMA_INVALID");
            return None;
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            f.insert("DESKDB_NO_SCHEMA");
            return None;
        }
        Err(e) if e.to_string().contains("no such table") => {
            f.insert("DESKDB_NO_SCHEMA");
            return None;
        }
        Err(_) => {
            f.insert("DESKDB_NOT_SQLITE");
            return None;
        }
    };
    let digits = (1..=6).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    let Some(found) = text.parse::<u64>().ok().filter(|_| digits) else {
        f.insert("DESKDB_SCHEMA_INVALID");
        return None;
    };
    if found > DESK_SCHEMA {
        f.insert("DESKDB_NEWER");
    } else if found < DESK_SCHEMA {
        f.insert("DESKDB_OLDER");
    }
    Some(Detail::Schema {
        expected: DESK_SCHEMA,
        found,
    })
}

/// The report when no home could be named at all (an empty `ENDORA_HOME`, no `HOME`).
pub fn refused_home(codes: Codes) -> Report {
    Report {
        checks: vec![check("home.path", codes, None)],
    }
    .finish("SKIPPED_BAD_PATH")
}

/// Runs every check against `home`. Read only.
#[allow(clippy::too_many_lines)]
pub fn run(home: &str, o: &Options) -> Report {
    let mut r = Report { checks: Vec::new() };
    let uid = o.uid;
    let f = path_findings(home);
    if !f.is_empty() {
        r.checks.push(check("home.path", f, None));
        return r.finish("SKIPPED_BAD_PATH");
    }
    r.checks.push(check("home.path", Codes::new(), None));
    if !symlink_findings(home).is_empty() {
        r.checks
            .push(check("home.ancestors", Codes::from(["PATH_SYMLINK"]), None));
        return r.finish("SKIPPED_UNSAFE_PATH");
    }
    let mut anc = Codes::new();
    let mut parent = Path::new(home).parent();
    while let Some(p) = parent.filter(|p| *p != Path::new("/")) {
        if let Ok(m) = fs::symlink_metadata(p) {
            if mode_of(&m) & 0o022 != 0 && mode_of(&m) & 0o1000 == 0 {
                anc.insert("ANCESTOR_WRITABLE");
            }
        }
        parent = p.parent();
    }
    r.checks.push(check("home.ancestors", anc, None));

    let Ok(root) = fs::symlink_metadata(home) else {
        r.checks
            .push(check("home.root", Codes::from(["ROOT_MISSING"]), None));
        return r.finish("SKIPPED_NO_ROOT");
    };
    let mut rc = Codes::new();
    if root.is_dir() {
        if root.uid() != uid {
            rc.insert("ROOT_OWNER");
        }
        if mode_of(&root) & 0o022 != 0 {
            rc.insert("ROOT_WRITABLE");
        } else if mode_of(&root) & 0o077 != 0 {
            rc.insert("ROOT_READABLE_BY_OTHERS");
        }
    } else {
        rc.insert("ROOT_NOT_DIR");
    }
    let not_dir = rc.contains("ROOT_NOT_DIR");
    r.checks.push(check("home.root", rc, None));
    if not_dir {
        return r.finish("SKIPPED_NO_ROOT");
    }

    let mut lc = Codes::new();
    let mut dirs_ok: Vec<&str> = Vec::new();
    for name in LAYOUT_ALL {
        let p = format!("{home}/{name}");
        match fs::symlink_metadata(&p) {
            Err(_) => {
                if LAYOUT_REQUIRED.contains(&name) {
                    lc.insert("LAYOUT_MISSING");
                }
            }
            Ok(m) if m.file_type().is_symlink() => {
                lc.insert("DIR_SYMLINK");
            }
            Ok(m) if !m.is_dir() => {
                lc.insert(if LAYOUT_REQUIRED.contains(&name) {
                    "LAYOUT_MISSING"
                } else {
                    "DIR_NOT_DIR"
                });
            }
            Ok(m) => {
                dirs_ok.push(name);
                if m.uid() != uid {
                    lc.insert("DIR_OWNER");
                }
                if mode_of(&m) & 0o077 != 0 {
                    lc.insert("DIR_MODE");
                }
            }
        }
    }
    r.checks.push(check("home.layout", lc, None));
    r.checks.push(check("home.tree", walk_tree(home), None));

    let core_dir = format!("{home}/core");
    let desk_dir = format!("{home}/desk");
    let (core_ok, desk_ok) = (dirs_ok.contains(&"core"), dirs_ok.contains(&"desk"));
    let db_path = format!("{core_dir}/foundation.db");

    // The owner token: lstat only, never opened.
    if core_ok {
        let codes = match file_codes(Path::new(&format!("{core_dir}/owner.token")), uid, TOKEN) {
            None if fs::symlink_metadata(&db_path).is_ok() => Codes::from(["TOKEN_MISSING"]),
            None => Codes::from(["TOKEN_MISSING_PREINIT"]),
            Some((mut c, Some(m))) if m.is_file() => {
                if m.len() == 0 {
                    c.insert("TOKEN_EMPTY");
                } else if m.len() > 4096 {
                    c.insert("TOKEN_SIZE");
                }
                c
            }
            Some((c, _)) => c,
        };
        r.checks.push(check("core.token", codes, None));
    } else {
        r.checks.push(skipped("core.token", "SKIPPED_LAYOUT"));
    }

    // Core's config.
    let core_conf_path = format!("{core_dir}/foundation.conf");
    let mut core_view: Option<CoreView> = None;
    let mut core_text = String::new();
    if core_ok {
        match file_codes(Path::new(&core_conf_path), uid, CONF) {
            None => r
                .checks
                .push(check("core.config", Codes::from(["CONF_MISSING"]), None)),
            Some((mut c, m)) => {
                let mut line = None;
                if m.is_some_and(|m| m.is_file()) {
                    match home::read_regular_bounded(
                        Path::new(&core_conf_path),
                        home::MAX_CONF_BYTES,
                    ) {
                        Err(_) => {
                            c.insert("CONF_UNREADABLE");
                        }
                        Ok(b) => match String::from_utf8(b) {
                            Err(_) => {
                                c.insert("CONF_ENCODING");
                            }
                            Ok(t) => {
                                match read_core_view(&t) {
                                    Ok(v) => core_view = Some(v),
                                    Err((code, n)) => {
                                        c.insert(code);
                                        line = Some(n);
                                    }
                                }
                                core_text = t;
                            }
                        },
                    }
                }
                r.checks
                    .push(check("core.config", c, line.map(Detail::Line)));
            }
        }
    } else {
        r.checks.push(skipped("core.config", "SKIPPED_LAYOUT"));
    }

    // The Desk's config: the installed Desk is the authority; the structural reader stands in.
    let desk_conf_path = format!("{desk_dir}/desk.conf");
    let mut desk_conf: Option<DeskConf> = None;
    let mut desk_text = String::new();
    if desk_ok {
        match file_codes(Path::new(&desk_conf_path), uid, CONF) {
            None => r
                .checks
                .push(check("desk.config", Codes::from(["CONF_MISSING"]), None)),
            Some((mut c, m)) => {
                let mut line = None;
                if m.is_some_and(|m| m.is_file()) {
                    let mut local: Result<DeskConf, (&'static str, Option<usize>)> =
                        Err(("CONF_UNREADABLE", None));
                    if let Ok(b) =
                        home::read_regular_bounded(Path::new(&desk_conf_path), home::MAX_CONF_BYTES)
                    {
                        local = match String::from_utf8(b) {
                            Err(_) => Err(("CONF_ENCODING", None)),
                            Ok(t) => {
                                let v = read_desk_view(&t).map(|v| DeskConf {
                                    snapshot: v.snapshot,
                                    db: v.db,
                                    listen: v.listen,
                                    envelope_dir: v.envelope_dir,
                                    owner_lines: v.owner_lines,
                                    models: v.models.into_iter().map(|m| m.hostport).collect(),
                                });
                                desk_text = t;
                                v
                            }
                        };
                    }
                    match desk_check_config(home, uid, o.desk_timeout) {
                        DeskVerdict::Ok(mut d) => {
                            if let Ok(v) = &local {
                                d.models.clone_from(&v.models);
                            }
                            desk_conf = Some(d);
                        }
                        DeskVerdict::Refused(code, n) => {
                            c.insert(code);
                            line = n;
                        }
                        DeskVerdict::Problem(code) => {
                            c.insert(code);
                            match local {
                                Ok(d) => desk_conf = Some(d),
                                Err((code, n)) => {
                                    c.insert(code);
                                    line = n;
                                }
                            }
                        }
                    }
                }
                r.checks
                    .push(check("desk.config", c, line.map(Detail::Line)));
            }
        }
    } else {
        r.checks.push(skipped("desk.config", "SKIPPED_LAYOUT"));
    }

    // The two configs against each other.
    let first_words =
        |t: &str| -> Vec<String> { conf_lines(t).map(|(_, w)| w[0].to_owned()).collect() };
    let both_files = fs::symlink_metadata(&core_conf_path).is_ok_and(|m| m.is_file())
        && fs::symlink_metadata(&desk_conf_path).is_ok_and(|m| m.is_file());
    if !(core_ok && desk_ok && both_files) {
        r.checks
            .push(skipped("cross.snapshot", "SKIPPED_NO_CONFIG"));
        r.checks.push(skipped("cross.paths", "SKIPPED_NO_CONFIG"));
    } else {
        let swapped = first_words(&desk_text).iter().any(|w| w == "snapshot-file")
            || first_words(&core_text).iter().any(|w| w == "snapshot");
        let snapshot_base = format!("{home}/snapshot");
        match (&core_view, &desk_conf) {
            _ if swapped => r.checks.push(check(
                "cross.snapshot",
                Codes::from(["SNAPSHOT_KEYWORD_SWAPPED"]),
                None,
            )),
            (Some(cv), Some(dc)) => {
                let mut c = Codes::new();
                match &cv.snapshot_file {
                    None => {
                        c.insert("CORE_SNAPSHOT_MISSING");
                    }
                    Some(sf) => {
                        for v in [sf, &dc.snapshot] {
                            c.extend(contained_codes(
                                v,
                                &snapshot_base,
                                "SNAPSHOT_PATH_UNSAFE",
                                "SNAPSHOT_OUTSIDE_HOME",
                            ));
                        }
                        if *sf != dc.snapshot {
                            c.insert("SNAPSHOT_MISMATCH");
                        }
                    }
                }
                if cv.snapshot_lines > 1 {
                    c.insert("CORE_SNAPSHOT_DUPLICATE");
                }
                r.checks.push(check("cross.snapshot", c, None));
            }
            _ => r
                .checks
                .push(skipped("cross.snapshot", "SKIPPED_CONFIG_INVALID")),
        }
        match (&core_view, &desk_conf) {
            (Some(cv), Some(dc)) => {
                let mut c = contained_codes(
                    &dc.snapshot,
                    &snapshot_base,
                    "SNAPSHOT_PATH_UNSAFE",
                    "SNAPSHOT_OUTSIDE_HOME",
                );
                c.extend(contained_codes(
                    &dc.db,
                    &format!("{home}/desk"),
                    "DESK_DB_PATH_UNSAFE",
                    "DESK_DB_OUTSIDE_HOME",
                ));
                if let Some(nf) = &cv.notice_file {
                    c.extend(contained_codes(
                        nf,
                        home,
                        "NOTICE_PATH_UNSAFE",
                        "NOTICE_OUTSIDE_HOME",
                    ));
                }
                if dc
                    .envelope_dir
                    .as_deref()
                    .is_some_and(|e| !path_shape_ok(e) || !symlink_findings(e).is_empty())
                {
                    c.insert("ENVELOPE_PATH_UNSAFE");
                }
                if dc.owner_lines {
                    c.insert("DESK_OWNER_LINES_PRESENT");
                }
                r.checks.push(check("cross.paths", c, None));
            }
            _ => r
                .checks
                .push(skipped("cross.paths", "SKIPPED_CONFIG_INVALID")),
        }
    }

    match &desk_conf {
        Some(dc) => r
            .checks
            .push(check("desk.listen", listen_findings(&dc.listen), None)),
        None => r
            .checks
            .push(skipped("desk.listen", "SKIPPED_CONFIG_INVALID")),
    }

    // Core's database header (never opened as a database) and the holder lease.
    if core_ok {
        let expected =
            u64::try_from(endora_foundation::infrastructure::SCHEMA_VERSION).unwrap_or(0);
        let (codes, detail) = match file_codes(Path::new(&db_path), uid, DB) {
            None => (Codes::from(["DB_ABSENT_PREINIT"]), None),
            Some((mut c, Some(m))) if m.is_file() => {
                let mut detail = None;
                if m.nlink() > 1 {
                    c.insert("DB_HARDLINK");
                }
                if mode_of(&m) & 0o400 != 0 {
                    match read_head(Path::new(&db_path), 100) {
                        Some(h) if h.len() == 100 && h.starts_with(b"SQLite format 3\0") => {
                            let found = u64::from(u32::from_be_bytes([h[60], h[61], h[62], h[63]]));
                            if found > expected {
                                c.insert("DB_NEWER");
                            } else if found < expected {
                                c.insert("DB_OLDER");
                            }
                            detail = Some(Detail::Schema { expected, found });
                        }
                        _ => {
                            c.insert("DB_NOT_SQLITE");
                        }
                    }
                }
                (c, detail)
            }
            Some((c, _)) => (c, None),
        };
        r.checks.push(check("core.db", codes, detail));

        let mut hc = Codes::new();
        match mount_table(o.platform).and_then(|t| fstype_for(&core_dir, &t)) {
            None => {
                hc.insert("FS_UNKNOWN");
            }
            Some(t) if REMOTE_FS.contains(&t.as_str()) || t.starts_with("fuse") => {
                hc.insert("FS_REMOTE");
            }
            Some(_) => {}
        }
        if let Ok(m) = fs::symlink_metadata(format!("{db_path}.holders")) {
            if !m.is_dir() || m.file_type().is_symlink() {
                hc.insert("HOLDERS_NOT_DIR");
            } else {
                if m.uid() != uid {
                    hc.insert("HOLDERS_OWNER");
                }
                if mode_of(&m) & 0o077 != 0 {
                    hc.insert("HOLDERS_MODE");
                }
            }
        }
        r.checks.push(check("core.holders", hc, None));
    } else {
        r.checks.push(skipped("core.db", "SKIPPED_LAYOUT"));
        r.checks.push(skipped("core.holders", "SKIPPED_LAYOUT"));
    }

    // The Desk's database, opened read only and immutable so nothing is created.
    if desk_ok {
        let ddb = format!("{desk_dir}/desk.db");
        let (codes, detail) = match file_codes(Path::new(&ddb), uid, DESKDB) {
            None => (Codes::from(["DESKDB_ABSENT_PREINIT"]), None),
            Some((mut c, Some(m))) if m.is_file() => {
                let d = desk_db_codes(Path::new(&ddb), mode_of(&m), &mut c);
                (c, d)
            }
            Some((c, _)) => (c, None),
        };
        r.checks.push(check("desk.db", codes, detail));
    } else {
        r.checks.push(skipped("desk.db", "SKIPPED_LAYOUT"));
    }

    // Optional, bounded, loopback-only model liveness.
    match (&desk_conf, o.check_models) {
        (_, false) => r.checks.push(skipped("models.live", "MODELS_NOT_CHECKED")),
        (None, true) => r
            .checks
            .push(skipped("models.live", "SKIPPED_CONFIG_INVALID")),
        (Some(dc), true) => {
            let mut c = Codes::new();
            if dc.models.is_empty() {
                c.insert("NO_MODELS_CONFIGURED");
            }
            for hp in &dc.models {
                if hp.rsplit_once(':').map(|(h, _)| h) != Some("127.0.0.1") {
                    c.insert("LIVENESS_127_ONLY");
                    continue;
                }
                let probed =
                    models::discover(&[("openai-compat".to_owned(), hp.clone())], &o.limits)
                        .remove(0);
                c.insert(match probed.status {
                    "found" => "MODEL_ENDPOINT_UP",
                    "unreachable" => "MODEL_UNREACHABLE",
                    _ => probed.code,
                });
            }
            r.checks.push(check("models.live", c, None));
        }
    }

    // Rendered units: owner and mode, then validated against THIS home, then the Core/Desk pair.
    if dirs_ok.contains(&"service") {
        let mut c = Codes::new();
        let mut seen = 0;
        let mut texts: BTreeMap<String, String> = BTreeMap::new();
        let mut names: Vec<String> = fs::read_dir(format!("{home}/service"))
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        for name in names
            .iter()
            .filter(|n| n.ends_with(".plist") || n.ends_with(".service"))
        {
            seen += 1;
            let p = format!("{home}/service/{name}");
            let Some((fc, m)) = file_codes(Path::new(&p), uid, UNIT_FILE) else {
                continue;
            };
            c.extend(fc);
            if !m.is_some_and(|m| m.is_file()) {
                continue;
            }
            match home::read_regular_bounded(Path::new(&p), 65_536).map(String::from_utf8) {
                Ok(Ok(t)) => {
                    c.extend(units::validate_file(name, &t, Some(home)));
                    texts.insert(name.clone(), t);
                }
                _ => {
                    c.insert("UNIT_UNREADABLE");
                }
            }
        }
        if let (Some(core), Some(desk)) = (
            texts.get("systemd-core.service"),
            texts.get("systemd-desk.service"),
        ) {
            c.extend(units::separation_findings(core, desk));
        }
        r.checks.push(if seen > 0 {
            check("service.units", c, None)
        } else {
            skipped("service.units", "NO_UNITS_RENDERED")
        });
    } else {
        r.checks.push(skipped("service.units", "NO_UNITS_RENDERED"));
    }

    // macOS quarantine: reported, never changed.
    if o.platform != Platform::Macos {
        r.checks.push(skipped("quarantine", "NOT_MACOS"));
    } else {
        let mut files = Vec::new();
        let (mut present, mut unsafe_name) = (false, false);
        if dirs_ok.contains(&"bin") {
            let mut names: Vec<std::ffi::OsString> = fs::read_dir(format!("{home}/bin"))
                .map(|rd| rd.filter_map(Result::ok).map(|e| e.file_name()).collect())
                .unwrap_or_default();
            names.sort();
            for raw in names {
                let plain = raw.to_str().filter(|n| {
                    (1..=64).contains(&n.len())
                        && n.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                        && home::output_ok(&format!("bin/{n}"))
                });
                let Some(name) = plain else {
                    unsafe_name = true; // never echoed, never handed to xattr
                    continue;
                };
                let p = Path::new(home).join("bin").join(name);
                if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let q = quarantine_entry(format!("bin/{name}"), read_quarantine(&p));
                present |= q.quarantined;
                files.push(q);
            }
        }
        let mut c = Codes::new();
        if present {
            c.insert("QUARANTINE_PRESENT");
        }
        if unsafe_name {
            c.insert("BIN_NAME_UNSAFE");
        }
        r.checks
            .push(check("quarantine", c, Some(Detail::Files(files))));
    }
    r.finish("SKIPPED")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_core_reader_knows_every_keyword_read_config_knows() {
        // Every `Some("keyword")` arm of `read_config` in main.rs must be one this reader accepts.
        let main = include_str!("main.rs");
        let start = main.find("fn read_config(").unwrap();
        let end = start + main[start..].find("\n}\n").unwrap();
        let body = &main[start..end];
        let mut keywords: Vec<&str> = body
            .split("Some(\"")
            .skip(1)
            .filter_map(|s| s.split('"').next())
            .collect();
        keywords.dedup();
        assert!(keywords.len() >= 19, "{keywords:?}");
        let samples: BTreeMap<&str, &str> = [
            ("probe", "probe a tcp 127.0.0.1:1 60"),
            ("action", "action a reversible true"),
            ("registry-host", "registry-host x"),
            ("registry-image", "registry-image x"),
            ("registry-pages", "registry-pages /x"),
            ("registry-pages-max-age", "registry-pages-max-age 1"),
            ("task-receipts", "task-receipts /x"),
            ("task-receipts-max-age", "task-receipts-max-age 1"),
            ("task-profile", "task-profile a b"),
            ("adapter", "adapter a b c observe"),
            ("adapter-image", "adapter-image x"),
            ("probe-env", "probe-env PATH"),
            ("git", "git /r main -- y"),
            ("claude-code", "claude-code b m 1 2"),
            ("claude-credential", "claude-credential /x"),
            ("claude-arg", "claude-arg x"),
            ("notice-file", "notice-file /x"),
            ("snapshot-file", "snapshot-file /x"),
            ("diagnosis-model", "diagnosis-model ollama 127.0.0.1:1 m"),
            ("responsibilities", "responsibilities on"),
            ("pairing", "pairing on"),
            ("pairing-listen", "pairing-listen 127.0.0.1:1"),
            ("responsibility-node", "responsibility-node node-primary"),
            ("responsibility-source", "responsibility-source a b 1"),
            (
                "home-automation-url",
                "home-automation-url http://127.0.0.1:1",
            ),
            (
                "home-automation-token-file",
                "home-automation-token-file /x",
            ),
            ("home-automation-policy", "home-automation-policy /x"),
        ]
        .into_iter()
        .collect();
        for k in &keywords {
            let line = samples.get(k).unwrap_or_else(|| {
                panic!("read_config knows `{k}`; add it to read_core_view and this table")
            });
            assert!(read_core_view(line).is_ok(), "{line}");
        }
        assert!(read_core_view("snapshot /x\n").is_err());
        // A fixed word is checked, so a line Core would refuse is not a pass here.
        for bad in [
            "pairing off\n",
            "responsibilities off\n",
            "responsibility-node node-other\n",
            "responsibility-source a b\n",
        ] {
            assert!(read_core_view(bad).is_err(), "{bad}");
        }
        assert_eq!(
            read_core_view("# c\nbogus\n").err(),
            Some(("CONF_UNKNOWN_LINE", 2))
        );
    }

    #[test]
    fn listen_forms_match_the_measured_desk_resolver() {
        for (addr, want) in [
            ("127.0.0.1:10002", ""),
            ("[::1]:10002", ""),
            ("::1:10002", ""),
            ("127.0.0.1:+80", ""),
            ("0.0.0.0:10002", "LISTEN_NOT_LOOPBACK"),
            ("[::]:1", "LISTEN_NOT_LOOPBACK"),
            ("192.0.2.1:1", "LISTEN_NOT_LOOPBACK"),
            ("[127.0.0.1]:1", "LISTEN_FORMAT"),
            ("]127.0.0.1[:1", "LISTEN_FORMAT"),
            ("[::1:1", "LISTEN_FORMAT"),
            ("127.0.0.1:65536", "LISTEN_FORMAT"),
            (":1", "LISTEN_FORMAT"),
            ("localhost:1", "LISTEN_NAME_NOT_RESOLVED"),
            ("example.com:1", "LISTEN_NOT_LOOPBACK"),
        ] {
            let got = listen_findings(addr);
            if want.is_empty() {
                assert!(got.is_empty(), "{addr}: {got:?}");
            } else {
                assert!(got.contains(want), "{addr}: {got:?}");
            }
        }
    }

    #[test]
    fn mount_tables_are_read_longest_point_first_and_remote_is_named() {
        let info = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                    40 22 0:40 / /srv/my\\040data rw - nfs4 server:/x rw\n\
                    41 22 0:41 / /srv/fz rw shared:1 - fuse.sshfs x rw\n";
        let t = parse_mountinfo(info);
        assert_eq!(fstype_for("/srv/my data/core", &t).as_deref(), Some("nfs4"));
        assert_eq!(
            fstype_for("/srv/fz/core", &t).as_deref(),
            Some("fuse.sshfs")
        );
        assert_eq!(fstype_for("/srv/other", &t).as_deref(), Some("ext4"));
        let mac = "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled)\n\
                   //u@nas/share on /Volumes/share (smbfs, nodev, nosuid)\n";
        let t = parse_mount_output(mac);
        assert_eq!(fstype_for("/Volumes/share/e", &t).as_deref(), Some("smbfs"));
        assert_eq!(fstype_for("/elsewhere", &t), None);
    }

    #[test]
    fn a_quarantine_value_is_reduced_to_flags_and_a_plain_agent() {
        let q = quarantine_entry(
            "bin/x".into(),
            Some("0083;65a1b2c3;Safari;ABCD-1234".into()),
        );
        assert!(q.quarantined);
        assert_eq!((q.flags.as_str(), q.agent.as_str()), ("0083", "Safari"));
        let q = quarantine_entry("bin/x".into(), Some("0083;65a1;\u{1b}[31mEvil;x".into()));
        assert_eq!(q.agent, "?");
        let q = quarantine_entry("bin/x".into(), Some("garbage".into()));
        assert_eq!((q.flags.as_str(), q.agent.as_str()), ("?", "?"));
        assert!(!quarantine_entry("bin/x".into(), None).quarantined);
    }

    #[test]
    fn the_desk_answer_is_read_strictly() {
        let ok = br#"{"db":"/h/desk/desk.db","envelope_dir":null,"listen":"127.0.0.1:1","model_count":0,"ok":true,"owner_lines":false,"schema":"desk-config-v1","snapshot":"/h/s"}"#;
        assert!(matches!(parse_desk_answer(ok, Some(0)), DeskVerdict::Ok(_)));
        assert!(matches!(
            parse_desk_answer(ok, Some(1)),
            DeskVerdict::Problem(_)
        ));
        let bad_count =
            String::from_utf8_lossy(ok).replace("\"model_count\":0", "\"model_count\":true");
        assert!(matches!(
            parse_desk_answer(bad_count.as_bytes(), Some(0)),
            DeskVerdict::Problem(_)
        ));
        let refused = br#"{"code":"CONF_DUPLICATE","line":2,"ok":false,"schema":"desk-config-v1"}"#;
        assert!(matches!(
            parse_desk_answer(refused, Some(1)),
            DeskVerdict::Refused("CONF_DUPLICATE", Some(2))
        ));
        let odd =
            br#"{"code":"CONF_FROM_THE_FUTURE","line":null,"ok":false,"schema":"desk-config-v1"}"#;
        assert!(matches!(
            parse_desk_answer(odd, Some(1)),
            DeskVerdict::Refused("CONF_INVALID", None)
        ));
        let zero = br#"{"code":"CONF_DUPLICATE","line":0,"ok":false,"schema":"desk-config-v1"}"#;
        assert!(matches!(
            parse_desk_answer(zero, Some(1)),
            DeskVerdict::Problem(_)
        ));
        assert!(matches!(
            parse_desk_answer("caf\u{e9}".as_bytes(), Some(0)),
            DeskVerdict::Problem(_)
        ));
    }

    #[test]
    fn a_slow_desk_binary_is_cut_by_the_timeout() {
        // macOS keeps $TMPDIR under the `/var` link and doctor refuses a home under a link, so the
        // scratch root is canonical.
        let dir = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("doctor-slow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("h");
        fs::create_dir_all(home.join("bin")).unwrap();
        for d in [&dir, &home, &home.join("bin")] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let bin = home.join("bin/endora-desk");
        fs::write(&bin, "#!/bin/sh\nsleep 5\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = home::effective_uid().unwrap();
        let started = Instant::now();
        let v = desk_check_config(home.to_str().unwrap(), uid, Duration::from_millis(300));
        assert!(matches!(v, DeskVerdict::Problem("DESK_BINARY_TIMEOUT")));
        assert!(started.elapsed() < Duration::from_secs(3));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_report_is_ascii_sorted_and_carries_no_path() {
        let r = Report {
            checks: vec![check(
                "core.db",
                Codes::new(),
                Some(Detail::Schema {
                    expected: 12,
                    found: 12,
                }),
            )],
        }
        .finish("SKIPPED");
        let j = r.json();
        assert!(j.starts_with(
            "{\"checks\":[{\"codes\":[\"SKIPPED\"],\"id\":\"home.path\",\"status\":\"skipped\"}"
        ));
        assert!(j.contains("{\"codes\":[\"OK\"],\"detail\":{\"expected\":12,\"found\":12},\"id\":\"core.db\",\"status\":\"pass\"}"));
        assert!(j.ends_with("\"schema\":\"endora-doctor-v1\",\"status\":\"pass\"}\n"));
        let parsed: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(parsed["counts"]["skipped"], 16);
        assert!(home::output_ok(&j) && home::output_ok(&r.text()));
    }
}
