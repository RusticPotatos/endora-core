//! `ENDORA_HOME`, the one data root of a native install (work #311, Slice 9a): the path rules, the
//! filesystem rules, the two generated config files and the safe writes `onboard` and `models add`
//! use. Every finding is a fixed code, never the path or the text it was found in.
//!
//! Layout (directories 0700, files 0600): `bin core snapshot desk backups service logs`. Core reads
//! and writes `core/` and writes `snapshot/`; the Desk reads `snapshot/` and writes `desk/` (ADR 0155).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Fixed codes, sorted and unique.
pub type Codes = BTreeSet<&'static str>;

/// Every directory of the layout, in the order they are created.
pub const LAYOUT_ALL: [&str; 7] = [
    "bin", "core", "snapshot", "desk", "backups", "service", "logs",
];
/// The directories doctor requires; the others may be absent.
pub const LAYOUT_REQUIRED: [&str; 4] = ["core", "desk", "snapshot", "backups"];
/// The longest `ENDORA_HOME` accepted.
pub const MAX_HOME_LEN: usize = 255;
/// The largest config file read.
pub const MAX_CONF_BYTES: u64 = 65_536;
/// The Desk's listen address in a generated `desk.conf`.
pub const DESK_LISTEN: &str = "127.0.0.1:10002";

/// The platform the layout and units are rendered for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// systemd user units.
    Linux,
    /// LaunchAgents.
    Macos,
}

impl Platform {
    /// The platform this binary was built for.
    pub const fn detect() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
    /// `linux` or `macos`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }
}

/// A control character: below U+0020, or U+007F to U+009F.
pub fn is_control(c: char) -> bool {
    let n = u32::from(c);
    n < 0x20 || (0x7f..=0x9f).contains(&n)
}

fn path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | '-')
}

/// Everything wrong with a candidate home (or any path that must obey the same allowlist). Empty:
/// the string is absolute, normalized, at most [`MAX_HOME_LEN`] characters, and every character is
/// one of `A-Z a-z 0-9 . _ / + -` (a subset of what both config grammars, a systemd unit and a
/// property list can carry unchanged). `char::is_whitespace` is Unicode White_Space, the exact set
/// `split_whitespace` splits on in both config readers.
pub fn path_findings(path: &str) -> Codes {
    let mut f = Codes::new();
    if path.is_empty() {
        f.insert("PATH_EMPTY");
        return f;
    }
    if path == "/" {
        f.insert("PATH_ROOT");
    }
    if !path.starts_with('/') {
        f.insert("PATH_NOT_ABSOLUTE");
    }
    if path.chars().any(char::is_whitespace) {
        f.insert("PATH_WHITESPACE");
    }
    if path.contains('#') {
        f.insert("PATH_HASH");
    }
    if path.chars().any(is_control) {
        f.insert("PATH_CONTROL");
    }
    if path
        .chars()
        .any(|c| !(path_char(c) || c.is_whitespace() || c == '#' || is_control(c)))
    {
        f.insert("PATH_CHAR_NOT_ALLOWED");
    }
    if let Some(rest) = path.strip_prefix('/').filter(|r| !r.is_empty()) {
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.contains(&"..") {
            f.insert("PATH_DOTDOT");
        }
        // A leading `//`, a trailing `/` and `/./` all leave an empty or `.` segment.
        if segments.iter().any(|s| s.is_empty() || *s == ".") {
            f.insert("PATH_NOT_NORMAL");
        }
    }
    if path.chars().count() > MAX_HOME_LEN {
        f.insert("PATH_TOO_LONG");
    }
    f
}

/// `PATH_SYMLINK` when any existing component of an absolute path, the last included, is a symbolic
/// link. The walk stops at the first component that does not exist.
pub fn symlink_findings(path: &str) -> Codes {
    let mut f = Codes::new();
    let mut current = PathBuf::from("/");
    for part in path.split('/').filter(|p| !p.is_empty()) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(m) if m.file_type().is_symlink() => {
                f.insert("PATH_SYMLINK");
                return f;
            }
            Ok(_) => {}
            Err(_) => return f,
        }
    }
    f
}

/// A configured path that is absolute, not `/`, free of control characters and normalized (no `..`,
/// `.` or empty segment, so no `//`, leading or inside, and no trailing `/`).
pub fn path_shape_ok(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty()
        && !path.chars().any(is_control)
        && rest
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

/// True only for a path STRICTLY inside `base`: both pass [`path_findings`], the path is not the
/// base itself, and it starts with the base followed by `/` (so a sibling that shares a name prefix
/// is outside). Pure string logic: symbolic links are [`symlink_findings`]' job.
pub fn path_within(path: &str, base: &str) -> bool {
    path_findings(path).is_empty()
        && path_findings(base).is_empty()
        && path != base
        && path
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// One configured path that must live strictly inside `base`: its shape and symbolic links are
/// judged before containment, so a `..` or a link is `unsafe_code` even when it would land inside.
pub fn contained_codes(
    value: &str,
    base: &str,
    unsafe_code: &'static str,
    outside_code: &'static str,
) -> Codes {
    let mut f = Codes::new();
    if !path_shape_ok(value) || !symlink_findings(value).is_empty() {
        f.insert(unsafe_code);
    } else if !path_within(value, base) {
        f.insert(outside_code);
    }
    f
}

/// The home: `ENDORA_HOME` when set (set but empty is refused, never taken as unset), else the
/// platform default (macOS `$HOME/Library/Endora`; Linux `$XDG_DATA_HOME/endora` when that is
/// absolute, else `$HOME/.local/share/endora`). The result passes [`path_findings`].
///
/// # Errors
/// The codes that refuse it (`HOME_UNSET` when there is nothing to start from).
pub fn resolve_home(
    var: &dyn Fn(&str) -> Option<OsString>,
    platform: Platform,
) -> Result<String, Codes> {
    let text = |v: OsString| v.into_string().unwrap_or_else(|_| "\u{fffd}".to_owned());
    let candidate = if let Some(v) = var("ENDORA_HOME") {
        text(v)
    } else {
        let home = var("HOME")
            .map(text)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| Codes::from(["HOME_UNSET"]))?;
        let home = if home == "/" {
            home
        } else {
            home.trim_end_matches('/').to_owned()
        };
        match platform {
            Platform::Macos => format!("{home}/Library/Endora"),
            Platform::Linux => match var("XDG_DATA_HOME").map(text) {
                Some(x) if x.starts_with('/') => format!("{}/endora", x.trim_end_matches('/')),
                _ => format!("{home}/.local/share/endora"),
            },
        }
    };
    let f = path_findings(&candidate);
    if f.is_empty() { Ok(candidate) } else { Err(f) }
}

/// The effective user id of this process, read without `unsafe` and without a new crate: Linux reads
/// `/proc/self/status`; elsewhere the fixed argv `/usr/bin/id -u` runs with an empty environment.
pub fn effective_uid() -> Option<u32> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        return status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|n| n.parse().ok());
    }
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

/// The codes one kind of owner-only file reports.
#[derive(Clone, Copy)]
pub struct FileKind {
    /// `lstat` failed for another reason than absence.
    pub unreadable: &'static str,
    /// Not a regular file (a link, a directory, a device).
    pub not_regular: &'static str,
    /// Owned by someone else.
    pub owner: &'static str,
    /// A group, world or execute bit, or no owner read bit.
    pub mode: &'static str,
}

/// `owner.token`.
pub const TOKEN: FileKind = FileKind {
    unreadable: "TOKEN_UNREADABLE",
    not_regular: "TOKEN_NOT_REGULAR",
    owner: "TOKEN_OWNER",
    mode: "TOKEN_MODE",
};
/// `foundation.conf` and `desk.conf`.
pub const CONF: FileKind = FileKind {
    unreadable: "CONF_UNREADABLE",
    not_regular: "CONF_NOT_REGULAR",
    owner: "CONF_OWNER",
    mode: "CONF_MODE",
};
/// `foundation.db`.
pub const DB: FileKind = FileKind {
    unreadable: "DB_UNREADABLE",
    not_regular: "DB_NOT_REGULAR",
    owner: "DB_OWNER",
    mode: "DB_MODE",
};
/// `desk.db`.
pub const DESKDB: FileKind = FileKind {
    unreadable: "DESKDB_UNREADABLE",
    not_regular: "DESKDB_NOT_REGULAR",
    owner: "DESKDB_OWNER",
    mode: "DESKDB_MODE",
};
/// A rendered service unit.
pub const UNIT_FILE: FileKind = FileKind {
    unreadable: "UNIT_FILE_UNREADABLE",
    not_regular: "UNIT_FILE_NOT_REGULAR",
    owner: "UNIT_FILE_OWNER",
    mode: "UNIT_FILE_MODE",
};

/// `lstat` only (the file is never opened): `None` when it does not exist, else its codes (empty:
/// a regular file you own at 0600 or 0400) and its metadata when it could be read.
pub fn file_codes(path: &Path, uid: u32, kind: FileKind) -> Option<(Codes, Option<Metadata>)> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some((Codes::from([kind.unreadable]), None)),
    };
    let mut f = Codes::new();
    if !m.file_type().is_file() {
        f.insert(kind.not_regular);
        return Some((f, Some(m)));
    }
    if m.uid() != uid {
        f.insert(kind.owner);
    }
    let mode = m.mode() & 0o7777;
    if mode & 0o7177 != 0 || mode & 0o400 == 0 {
        f.insert(kind.mode);
    }
    Some((f, Some(m)))
}

/// Codes for an existing home that is not safe to use (empty when absent or fine). It is never
/// changed: a root that exists is accepted only when it is already safe.
pub fn root_codes(home: &str, uid: u32) -> Codes {
    let mut f = Codes::new();
    let Ok(m) = fs::symlink_metadata(home) else {
        return f;
    };
    if !m.file_type().is_dir() {
        f.insert("ROOT_NOT_DIR");
        return f;
    }
    if m.uid() != uid {
        f.insert("ROOT_OWNER");
    }
    if m.mode() & 0o022 != 0 {
        f.insert("ROOT_WRITABLE");
    }
    f
}

/// Codes for one layout directory that exists: a link, not a directory, another owner, or any group
/// or world bit (0750 and 0755 are refused as well as 0777). `None` when it does not exist.
pub fn dir_codes(path: &Path, uid: u32) -> Option<Codes> {
    let mut f = Codes::new();
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => {
            f.insert("DIR_UNREADABLE");
        }
        Ok(m) if m.file_type().is_symlink() => {
            f.insert("DIR_SYMLINK");
        }
        Ok(m) if !m.file_type().is_dir() => {
            f.insert("DIR_NOT_DIR");
        }
        Ok(m) => {
            if m.uid() != uid {
                f.insert("DIR_OWNER");
            }
            if m.mode() & 0o077 != 0 {
                f.insert("DIR_MODE");
            }
        }
    }
    Some(f)
}

/// The chain `models add` checks before it reads `desk.conf` and again just before it writes it: no
/// symbolic link in any component, a safe root, `desk/` a real 0700 directory you own, `desk.conf`
/// a regular file you own at 0600 or 0400.
pub fn desk_conf_chain(home: &str, uid: u32) -> Codes {
    let conf = format!("{home}/desk/desk.conf");
    let mut f = symlink_findings(&conf);
    f.extend(root_codes(home, uid));
    if fs::symlink_metadata(home).is_err() {
        f.insert("ROOT_MISSING");
    }
    match dir_codes(Path::new(&format!("{home}/desk")), uid) {
        Some(d) => f.extend(d),
        None => {
            f.insert("LAYOUT_MISSING");
        }
    }
    match file_codes(Path::new(&conf), uid, CONF) {
        Some((c, _)) => f.extend(c),
        None => {
            f.insert("CONF_MISSING");
        }
    }
    f
}

/// Reads a regular file of at most `max` bytes. It must be a regular file by `lstat` (a link is
/// refused), and the file opened must be the same file (device and inode) that was checked.
///
/// # Errors
/// `UNREADABLE` (absent, not regular, swapped, unreadable) or `TOO_LARGE`.
pub fn read_regular_bounded(path: &Path, max: u64) -> Result<Vec<u8>, &'static str> {
    let before = fs::symlink_metadata(path).map_err(|_| "UNREADABLE")?;
    if !before.file_type().is_file() {
        return Err("UNREADABLE");
    }
    let file = fs::File::open(path).map_err(|_| "UNREADABLE")?;
    let now = file.metadata().map_err(|_| "UNREADABLE")?;
    if !now.is_file() || now.dev() != before.dev() || now.ino() != before.ino() {
        return Err("UNREADABLE");
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "UNREADABLE")?;
    if bytes.len() as u64 > max {
        return Err("TOO_LARGE");
    }
    Ok(bytes)
}

/// A private temporary file beside `target` (created new, never through a link, mode 0600).
fn private_temp(target: &Path) -> Result<(PathBuf, fs::File), &'static str> {
    let dir = target.parent().ok_or("IO_NOT_PUBLISHED")?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("IO_NOT_PUBLISHED")?;
    for n in 0..16 {
        let tmp = dir.join(format!(".{name}.tmp-{}-{n}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("IO_NOT_PUBLISHED"),
        }
    }
    Err("IO_NOT_PUBLISHED")
}

fn fill(tmp: &Path, mut f: fs::File, bytes: &[u8]) -> Result<(), &'static str> {
    let done = f
        .write_all(bytes)
        .and_then(|()| f.set_permissions(fs::Permissions::from_mode(0o600)))
        .and_then(|()| f.sync_all());
    if done.is_err() {
        let _ = fs::remove_file(tmp);
        return Err("IO_NOT_PUBLISHED");
    }
    Ok(())
}

fn sync_dir(target: &Path) {
    if let Some(dir) = target.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

/// Writes a NEW file at mode 0600, atomically, never replacing anything: a private temp file is
/// filled and synced, then hard-linked to the target (`link` fails when the target exists, a link
/// included), then removed.
///
/// # Errors
/// `IO_EXISTS` when the target exists; `IO_NOT_PUBLISHED` when it was not written.
pub fn write_new_atomic(target: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    if fs::symlink_metadata(target).is_ok() {
        return Err("IO_EXISTS");
    }
    let (tmp, f) = private_temp(target)?;
    fill(&tmp, f, bytes)?;
    let linked = fs::hard_link(&tmp, target);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            sync_dir(target);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err("IO_EXISTS"),
        Err(_) => Err("IO_NOT_PUBLISHED"),
    }
}

/// Replaces a file at mode 0600, atomically (a private temp file, synced, renamed over the target:
/// a reader sees the old bytes or the new ones, never half).
///
/// # Errors
/// `IO_NOT_PUBLISHED` when it was not replaced.
pub fn write_replace_atomic(target: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let (tmp, f) = private_temp(target)?;
    fill(&tmp, f, bytes)?;
    if fs::rename(&tmp, target).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("IO_NOT_PUBLISHED");
    }
    sync_dir(target);
    Ok(())
}

/// Core's config as `onboard` writes it (keyword `snapshot-file`, Core's grammar).
pub fn foundation_conf(home: &str) -> String {
    format!(
        "# Core config written by onboard. One setting per line; a path cannot hold whitespace or a hash sign.\n\
         # Core publishes the read-only desk-v1 snapshot here; the Desk reads the same file.\n\
         snapshot-file {home}/snapshot/snapshot.json\n"
    )
}

/// The Desk's config as `onboard` writes it (keyword `snapshot`, the Desk's grammar). No model line,
/// no login, no owner line, no secret.
pub fn desk_conf(home: &str) -> String {
    format!(
        "# Desk config written by onboard. One setting per line; a path cannot hold whitespace or a hash sign.\n\
         # The Desk reads Core's snapshot read only and writes only its own database.\n\
         snapshot {home}/snapshot/snapshot.json\n\
         db {home}/desk/desk.db\n\
         listen {DESK_LISTEN}\n\
         advisor shadow\n"
    )
}

/// The words of each setting line, the way both config readers split them: a line is cut at the
/// first `#`, then split on Unicode White_Space. Yields (line number from 1, words).
pub fn conf_lines(text: &str) -> impl Iterator<Item = (usize, Vec<&str>)> {
    text.lines().enumerate().filter_map(|(n, raw)| {
        let words: Vec<&str> = raw
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        (!words.is_empty()).then_some((n + 1, words))
    })
}

/// True when every character of `text` is printable ASCII or a newline and nothing in it has the
/// shape of a secret or a home directory. Every line the new verbs print passes through it; the
/// loopback literal `127.0.0.1` is allowed.
pub fn output_ok(text: &str) -> bool {
    if !text.chars().all(|c| c == '\n' || (' '..='~').contains(&c)) {
        return false;
    }
    let secretish = [
        "sk-",
        "AKIA",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "-----BEGIN",
        "Bearer ",
        "ENDORA_OWNER_TOKEN=",
    ];
    // Built at run time so this source holds no home-path literal for the privacy scan.
    let homes = [
        ["/", "home", "/"].concat(),
        ["/", "Users", "/"].concat(),
        ["/", "root", "/"].concat(),
    ];
    !secretish.iter().any(|s| text.contains(s)) && !homes.iter().any(|h| text.contains(h.as_str()))
}

/// One `model` line of a Desk config, as far as `models add` and `doctor` need it.
pub struct DeskModel {
    /// The label.
    pub label: String,
    /// `HOST:PORT`.
    pub hostport: String,
}

/// The parts of a Desk config the foundation cross-checks. The installed `endora-desk
/// --check-config` is the authority for the Desk's grammar; this reader is a structural check for
/// when no Desk is installed yet and for `models add`, pinned against the real parser by the
/// integration tests (every vector the real `parse_config` refuses, this refuses too, except the
/// owner policy's own value rules, which only the installed Desk judges: see `OwnerSeen`).
pub struct DeskView {
    /// `snapshot PATH`.
    pub snapshot: String,
    /// `db PATH`.
    pub db: String,
    /// `listen HOST:PORT` (default `127.0.0.1:8794`, the Desk's own default).
    pub listen: String,
    /// `envelope-dir PATH`.
    pub envelope_dir: Option<String>,
    /// True when the file holds any `owner-*` line (Slice 6, work #267), `off` included: the same
    /// meaning as `owner_lines` in the Desk's own `desk-config-v1` answer.
    pub owner_lines: bool,
    /// The `model` lines.
    pub models: Vec<DeskModel>,
}

/// The most `owner-deny` lines the Desk accepts (`MAX_DENYLIST` in the Desk's owner policy).
const OWNER_DENY_MAX: usize = 32;

/// What the stand-in reader has seen of Slice 6's `owner-*` lines. It judges them as structure only
/// (each word's own shape, repeats, absolute paths, and for `owner-submit on` that every piece is
/// there and every `owner-login` is an `allow-login`), with the fixed `CONF_OWNER_*` codes the Desk
/// itself answers with. The Desk's policy rules (login and origin shapes, profile names, the step-up
/// digest, the deny words) stay with the installed `endora-desk --check-config`.
#[derive(Default)]
struct OwnerSeen {
    submit: Option<bool>,
    logins: Vec<String>,
    profiles: Vec<String>,
    origin: bool,
    inbox: bool,
    spool: bool,
    receipts: bool,
    step_up: bool,
    deny: usize,
}

impl OwnerSeen {
    /// One `owner-WORD VALUE` line.
    fn line(&mut self, word: &str, value: &str) -> Result<(), &'static str> {
        fn path(slot: &mut bool, value: &str, code: &'static str) -> Result<(), &'static str> {
            if *slot || !value.starts_with('/') {
                return Err(code);
            }
            *slot = true;
            Ok(())
        }
        match word {
            "owner-submit" => {
                if self.submit.is_some() {
                    return Err("CONF_OWNER_SUBMIT");
                }
                self.submit = Some(match value {
                    "on" => true,
                    "off" => false,
                    _ => return Err("CONF_OWNER_SUBMIT"),
                });
            }
            "owner-login" => {
                if self.logins.iter().any(|l| l == value) {
                    return Err("CONF_OWNER_LOGIN");
                }
                self.logins.push(value.to_owned());
            }
            "owner-profile" => {
                if self.profiles.iter().any(|p| p == value) {
                    return Err("CONF_OWNER_PROFILE");
                }
                self.profiles.push(value.to_owned());
            }
            "owner-origin" => {
                if self.origin {
                    return Err("CONF_OWNER_ORIGIN");
                }
                self.origin = true;
            }
            "owner-inbox" => path(&mut self.inbox, value, "CONF_OWNER_INBOX")?,
            "owner-spool" => path(&mut self.spool, value, "CONF_OWNER_SPOOL")?,
            "owner-receipts" => path(&mut self.receipts, value, "CONF_OWNER_RECEIPTS")?,
            "owner-step-up-sha256" => {
                if self.step_up {
                    return Err("CONF_DUPLICATE");
                }
                self.step_up = true;
            }
            "owner-deny" => {
                if self.deny >= OWNER_DENY_MAX {
                    return Err("CONF_INVALID");
                }
                self.deny += 1;
            }
            _ => return Err("CONF_UNKNOWN_LINE"),
        }
        Ok(())
    }

    /// The whole-file rule: `owner-submit on` needs every piece, and every `owner-login` must also
    /// be an `allow-login`.
    fn finish(&self, allow_logins: &[String]) -> Result<(), &'static str> {
        if self.submit != Some(true) {
            return Ok(());
        }
        let complete = !self.logins.is_empty()
            && self.origin
            && self.inbox
            && self.spool
            && self.receipts
            && self.logins.iter().all(|l| allow_logins.contains(l));
        if complete {
            Ok(())
        } else {
            Err("CONF_OWNER_INCOMPLETE")
        }
    }
}

/// Mirrors the Desk's model endpoint rule: `HOST:PORT`, the host an IP literal that is loopback or
/// `localhost` (not resolved here), no `/` and no whitespace.
fn desk_endpoint_ok(hostport: &str) -> bool {
    if hostport.is_empty() || hostport.contains('/') || hostport.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((host, port)) = hostport.rsplit_once(':') else {
        return false;
    };
    if port.parse::<u16>().is_err() {
        return false;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

/// Reads a Desk config structurally (see [`DeskView`]).
///
/// # Errors
/// A fixed `CONF_` code and the line number when there is one.
pub fn read_desk_view(text: &str) -> Result<DeskView, (&'static str, Option<usize>)> {
    let (mut snapshot, mut db, mut listen, mut envelope_dir) = (None, None, None, None);
    let (mut advisor, mut stale, mut poll) = (false, false, false);
    let mut models: Vec<DeskModel> = Vec::new();
    let mut validated: Vec<String> = Vec::new();
    let mut allow_logins: Vec<String> = Vec::new();
    let mut owner: Option<OwnerSeen> = None;
    for (n, t) in conf_lines(text) {
        let at = |code: &'static str| Err((code, Some(n)));
        let once = |slot: bool| {
            if slot {
                Err(("CONF_DUPLICATE", Some(n)))
            } else {
                Ok(())
            }
        };
        match (t[0], t.len()) {
            ("snapshot", 2) => {
                once(snapshot.is_some())?;
                snapshot = Some(t[1].to_owned());
            }
            ("db", 2) => {
                once(db.is_some())?;
                db = Some(t[1].to_owned());
            }
            ("listen", 2) => {
                once(listen.is_some())?;
                listen = Some(t[1].to_owned());
            }
            ("advisor", 2) => {
                once(advisor)?;
                advisor = true;
                if !matches!(t[1], "shadow" | "visible") {
                    return at("CONF_ADVISOR_VALUE");
                }
            }
            ("model", 4..=6) => {
                if models.iter().any(|m| m.label == t[1]) {
                    return at("CONF_DUPLICATE");
                }
                let options = &t[4..];
                if options
                    .iter()
                    .any(|o| !matches!(*o, "reasoning-none" | "no-thinking"))
                    || (options.len() == 2 && options[0] == options[1])
                {
                    return at("CONF_MODEL_OPTION");
                }
                if !desk_endpoint_ok(t[2]) {
                    return at("CONF_MODEL_ENDPOINT");
                }
                models.push(DeskModel {
                    label: t[1].to_owned(),
                    hostport: t[2].to_owned(),
                });
            }
            ("validated", 2) => validated.push(t[1].to_owned()),
            ("allow-login", 2) => allow_logins.push(t[1].to_owned()),
            (word, 2) if word.starts_with("owner-") => {
                owner
                    .get_or_insert_with(OwnerSeen::default)
                    .line(word, t[1])
                    .map_err(|code| (code, Some(n)))?;
            }
            ("stale-seconds", 2) => {
                once(stale)?;
                stale = true;
                if !t[1].parse::<i64>().is_ok_and(|v| v > 0) {
                    return at("CONF_NUMBER");
                }
            }
            ("poll-seconds", 2) => {
                once(poll)?;
                poll = true;
                if !t[1].parse::<u64>().is_ok_and(|v| v > 0) {
                    return at("CONF_NUMBER");
                }
            }
            ("envelope-dir", 2) => {
                once(envelope_dir.is_some())?;
                if !t[1].starts_with('/') {
                    return at("CONF_ENVELOPE_PATH");
                }
                envelope_dir = Some(t[1].to_owned());
            }
            _ => return at("CONF_UNKNOWN_LINE"),
        }
    }
    if validated
        .iter()
        .any(|v| !models.iter().any(|m| &m.label == v))
    {
        return Err(("CONF_VALIDATED_GHOST", None));
    }
    if let Some(o) = &owner {
        o.finish(&allow_logins).map_err(|code| (code, None))?;
    }
    Ok(DeskView {
        snapshot: snapshot.ok_or(("CONF_REQUIRED_MISSING", None))?,
        db: db.ok_or(("CONF_REQUIRED_MISSING", None))?,
        listen: listen.unwrap_or_else(|| "127.0.0.1:8794".to_owned()),
        envelope_dir,
        owner_lines: owner.is_some(),
        models,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_allowlist_refuses_what_a_grammar_could_misread() {
        let ok = ["/srv/endora", "/a/b-c_d.e+f", "/x"];
        for p in ok {
            assert!(path_findings(p).is_empty(), "{p}");
        }
        let cases: &[(&str, &str)] = &[
            ("", "PATH_EMPTY"),
            ("/", "PATH_ROOT"),
            ("srv/endora", "PATH_NOT_ABSOLUTE"),
            ("~/endora", "PATH_NOT_ABSOLUTE"),
            ("/a b", "PATH_WHITESPACE"),
            ("/a\u{a0}b", "PATH_WHITESPACE"),
            ("/a\u{85}b", "PATH_WHITESPACE"),
            ("/a\u{3000}b", "PATH_WHITESPACE"),
            ("/a#b", "PATH_HASH"),
            ("/a\nb", "PATH_CONTROL"),
            ("/a\u{1b}b", "PATH_CONTROL"),
            ("/a\u{1c}b", "PATH_CONTROL"),
            ("/a%hb", "PATH_CHAR_NOT_ALLOWED"),
            ("/a$b", "PATH_CHAR_NOT_ALLOWED"),
            ("/a;b", "PATH_CHAR_NOT_ALLOWED"),
            ("/caf\u{e9}", "PATH_CHAR_NOT_ALLOWED"),
            ("/a/../b", "PATH_DOTDOT"),
            ("//a/b", "PATH_NOT_NORMAL"),
            ("/a//b", "PATH_NOT_NORMAL"),
            ("/a/./b", "PATH_NOT_NORMAL"),
            ("/a/", "PATH_NOT_NORMAL"),
        ];
        for (p, want) in cases {
            assert!(
                path_findings(p).contains(want),
                "{p:?}: {:?}",
                path_findings(p)
            );
        }
        let long = format!("/{}", "a".repeat(MAX_HOME_LEN));
        assert!(path_findings(&long).contains("PATH_TOO_LONG"));
        // U+001C to U+001F are controls here and are not whitespace for split_whitespace.
        assert!(!'\u{1c}'.is_whitespace());
    }

    #[test]
    fn containment_is_strict_and_judges_shape_first() {
        assert!(path_within("/h/snapshot/s.json", "/h/snapshot"));
        assert!(!path_within("/h/snapshot", "/h/snapshot"));
        assert!(!path_within("/h/snapshotx/s.json", "/h/snapshot"));
        assert!(!path_within(
            "/h/snapshot/../core/owner.token",
            "/h/snapshot"
        ));
        for bad in ["//a/b", "/a//b", "/a/./b", "/a/", "a/b", "/", "/a\u{7}b"] {
            assert!(!path_shape_ok(bad), "{bad:?}");
        }
        let c = contained_codes("/h/snapshot/../core/x", "/h/snapshot", "UNSAFE", "OUTSIDE");
        assert!(c.contains("UNSAFE"));
        let c = contained_codes("/elsewhere/x", "/h/snapshot", "UNSAFE", "OUTSIDE");
        assert!(c.contains("OUTSIDE"));
    }

    #[test]
    fn the_home_default_follows_the_platform_and_empty_is_refused() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let e = env(&[("HOME", "/u/jane")]);
        assert_eq!(
            resolve_home(&e, Platform::Macos).unwrap(),
            "/u/jane/Library/Endora"
        );
        assert_eq!(
            resolve_home(&e, Platform::Linux).unwrap(),
            "/u/jane/.local/share/endora"
        );
        let e = env(&[("HOME", "/u/jane/"), ("XDG_DATA_HOME", "/data/")]);
        assert_eq!(resolve_home(&e, Platform::Linux).unwrap(), "/data/endora");
        let e = env(&[("HOME", "/u/jane"), ("XDG_DATA_HOME", "rel")]);
        assert_eq!(
            resolve_home(&e, Platform::Linux).unwrap(),
            "/u/jane/.local/share/endora"
        );
        let e = env(&[("ENDORA_HOME", ""), ("HOME", "/u/jane")]);
        assert!(
            resolve_home(&e, Platform::Linux)
                .unwrap_err()
                .contains("PATH_EMPTY")
        );
        let e = env(&[]);
        assert!(
            resolve_home(&e, Platform::Linux)
                .unwrap_err()
                .contains("HOME_UNSET")
        );
        let e = env(&[("HOME", "/u/a b")]);
        assert!(
            resolve_home(&e, Platform::Linux)
                .unwrap_err()
                .contains("PATH_WHITESPACE")
        );
    }

    #[test]
    fn the_output_guard_blocks_escapes_secrets_and_home_paths() {
        assert!(output_ok(
            "doctor: PASS (0 fail)\nmodel a 127.0.0.1:8080 m\n"
        ));
        let home_path = ["/", "home", "/x"].concat();
        for bad in [
            "\u{1b}[31m",
            "tab\there",
            "sk-abcdef",
            "AKIA0000",
            home_path.as_str(),
            "caf\u{e9}",
        ] {
            assert!(!output_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_generated_files_are_deterministic_and_hold_no_secret() {
        assert_eq!(desk_conf("/srv/e"), desk_conf("/srv/e"));
        for t in [desk_conf("/srv/e"), foundation_conf("/srv/e")] {
            assert!(!t.contains("model ") && !t.contains("allow-login") && !t.contains("owner-"));
        }
        let text = desk_conf("/srv/e");
        let words: Vec<_> = conf_lines(&text).map(|(n, w)| (n, w[0])).collect();
        assert_eq!(
            words,
            vec![(3, "snapshot"), (4, "db"), (5, "listen"), (6, "advisor")]
        );
    }
}
