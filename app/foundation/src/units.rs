//! The service units `onboard` renders DISABLED under `$ENDORA_HOME/service` (work #311, Slice 9a),
//! and the allowlist validators `onboard` runs before writing them and `doctor` runs on whatever sits
//! there later. Nothing here installs, loads, enables or starts a unit.
//!
//! The validators are allowlists, not deny lists: a systemd unit may hold only the sections `Unit`,
//! `Service` and `Install`, each once, and in them only the listed keys, each once, never empty (an
//! empty value RESETS a list in systemd), never a specifier (`%`), a line continuation or a byte
//! outside printable ASCII; the six hardening lines must be exact and in `[Service]`; `ExecStart` must
//! be the role's one argument vector; Core's only environment is the PATH of its own token, and the
//! Desk gets none (ADR 0155). A LaunchAgent must be `Disabled`, `Umask` 63, the role's one
//! `ProgramArguments`, and the Desk has no `EnvironmentVariables` at all, not even an empty one.
//!
//! The mount rules in the systemd units need unprivileged user namespaces in a `systemd --user`
//! instance; where the kernel refuses them systemd drops the sandboxing without an error, so on
//! Linux the Core/Desk separation is only as real as that support. The templates say so.

use std::collections::BTreeMap;

use crate::home::{Codes, path_findings};

const SYSTEMD_CORE: &str = "\
# Endora Core, systemd user unit. Rendered under $ENDORA_HOME/service and NOT installed or enabled.
# Installing and enabling it is the owner's decision. The environment holds only the PATH of the
# owner token file, never the token. Mirrors ADR 0155: Core writes its data and the snapshot, and
# cannot see the Desk's data.
# The serve command never proves or reads the owner token. When a git agent is configured, Core uses the PATH
# below only to build the agent's deny list (deny_paths), so the agent stays away from the token file.
# The mount rules below (ProtectSystem, ReadWritePaths, InaccessiblePaths) need unprivileged user namespaces in a
# systemd --user instance. Where the kernel or a security policy refuses them, systemd drops the mount
# sandboxing without an error, so this separation is contingent on that support.
[Unit]
Description=Endora Core (endora-foundation serve)

[Service]
Type=simple
ExecStart={{ENDORA_HOME}}/bin/endora-foundation --db {{ENDORA_HOME}}/core/foundation.db --config {{ENDORA_HOME}}/core/foundation.conf serve --every 60
Environment=ENDORA_OWNER_TOKEN_FILE={{ENDORA_HOME}}/core/owner.token
Restart=on-failure
RestartSec=30
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
RestrictSUIDSGID=true
ReadWritePaths={{ENDORA_HOME}}/core {{ENDORA_HOME}}/snapshot
InaccessiblePaths={{ENDORA_HOME}}/desk

[Install]
WantedBy=default.target
";

const SYSTEMD_DESK: &str = "\
# Endora Desk, systemd user unit. Rendered under $ENDORA_HOME/service and NOT installed or enabled.
# Installing and enabling it is the owner's decision. The Desk gets no environment, reads the snapshot
# read only, writes only its own data, and cannot see Core's data or owner token (ADR 0155).
# The mount rules below (ProtectSystem, ReadWritePaths, ReadOnlyPaths, InaccessiblePaths) need
# unprivileged user namespaces in a systemd --user instance. Where the kernel or a security policy
# refuses them, systemd drops the mount sandboxing without an error, so this separation is
# contingent on that support.
[Unit]
Description=Endora Desk (endora-desk, loopback only)

[Service]
Type=simple
ExecStart={{ENDORA_HOME}}/bin/endora-desk --config {{ENDORA_HOME}}/desk/desk.conf
Restart=on-failure
RestartSec=30
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
RestrictSUIDSGID=true
ReadWritePaths={{ENDORA_HOME}}/desk
ReadOnlyPaths={{ENDORA_HOME}}/snapshot
InaccessiblePaths={{ENDORA_HOME}}/core

[Install]
WantedBy=default.target
";

const LAUNCHD_CORE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Endora Core LaunchAgent. Shipped DISABLED: nothing runs until the owner enables it on purpose. -->
<!-- The environment holds only the PATH of the owner token file, never the token. -->
<!-- The serve command never proves or reads the owner token. When a git agent is configured, Core uses that PATH -->
<!-- only to build the agent's deny list (deny_paths), so the agent stays away from the token file. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>local.endora.core</string>
  <key>Disabled</key>
  <true/>
  <key>ProgramArguments</key>
  <array>
    <string>{{ENDORA_HOME}}/bin/endora-foundation</string>
    <string>--db</string>
    <string>{{ENDORA_HOME}}/core/foundation.db</string>
    <string>--config</string>
    <string>{{ENDORA_HOME}}/core/foundation.conf</string>
    <string>serve</string>
    <string>--every</string>
    <string>60</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>ENDORA_OWNER_TOKEN_FILE</key>
    <string>{{ENDORA_HOME}}/core/owner.token</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>{{ENDORA_HOME}}/core</string>
  <key>StandardOutPath</key>
  <string>{{ENDORA_HOME}}/logs/core.out.log</string>
  <key>StandardErrorPath</key>
  <string>{{ENDORA_HOME}}/logs/core.err.log</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>30</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Umask</key>
  <integer>63</integer>
</dict>
</plist>
"#;

const LAUNCHD_DESK: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Endora Desk LaunchAgent. Shipped DISABLED: nothing runs until the owner enables it on purpose. -->
<!-- The Desk gets no environment at all: no token, no path to Core data. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>local.endora.desk</string>
  <key>Disabled</key>
  <true/>
  <key>ProgramArguments</key>
  <array>
    <string>{{ENDORA_HOME}}/bin/endora-desk</string>
    <string>--config</string>
    <string>{{ENDORA_HOME}}/desk/desk.conf</string>
  </array>
  <key>WorkingDirectory</key>
  <string>{{ENDORA_HOME}}/desk</string>
  <key>StandardOutPath</key>
  <string>{{ENDORA_HOME}}/logs/desk.out.log</string>
  <key>StandardErrorPath</key>
  <string>{{ENDORA_HOME}}/logs/desk.err.log</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>30</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Umask</key>
  <integer>63</integer>
</dict>
</plist>
"#;

/// The unit file names rendered for each platform, Core first.
pub const SYSTEMD_NAMES: [&str; 2] = ["systemd-core.service", "systemd-desk.service"];
/// The LaunchAgent file names, Core first.
pub const LAUNCHD_NAMES: [&str; 2] = ["launchd-core.plist", "launchd-desk.plist"];

/// Renders one unit for `home` (which already passed [`path_findings`]). `None` for an unknown name.
pub fn render(name: &str, home: &str) -> Option<String> {
    let template = match name {
        "systemd-core.service" => SYSTEMD_CORE,
        "systemd-desk.service" => SYSTEMD_DESK,
        "launchd-core.plist" => LAUNCHD_CORE,
        "launchd-desk.plist" => LAUNCHD_DESK,
        _ => return None,
    };
    let text = template.replace("{{ENDORA_HOME}}", home);
    (!text.contains("{{")).then_some(text)
}

/// Validates a unit file by its name (`.plist` or `.service`).
pub fn validate_file(name: &str, text: &str, expected_home: Option<&str>) -> Codes {
    if name.ends_with(".plist") {
        validate_launchd(text, expected_home)
    } else {
        validate_systemd(text, expected_home)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Core,
    Desk,
}

fn exec_role(first: &str) -> Option<(Role, String)> {
    let (home, binary) = first.rsplit_once("/bin/")?;
    let role = match binary {
        "endora-foundation" => Role::Core,
        "endora-desk" => Role::Desk,
        _ => return None,
    };
    path_findings(home)
        .is_empty()
        .then(|| (role, home.to_owned()))
}

fn argv_ok(role: Role, home: &str, words: &[&str]) -> bool {
    match role {
        Role::Desk => {
            words
                == [
                    format!("{home}/bin/endora-desk").as_str(),
                    "--config",
                    format!("{home}/desk/desk.conf").as_str(),
                ]
        }
        Role::Core => {
            let base = [
                format!("{home}/bin/endora-foundation"),
                "--db".to_owned(),
                format!("{home}/core/foundation.db"),
                "--config".to_owned(),
                format!("{home}/core/foundation.conf"),
                "serve".to_owned(),
                "--every".to_owned(),
            ];
            words.len() == base.len() + 1
                && words.iter().zip(base.iter()).all(|(w, b)| *w == b)
                && every_ok(words[base.len()])
        }
    }
}

/// `serve --every N`: 1 to 999999 without a sign or a leading zero.
fn every_ok(n: &str) -> bool {
    (1..=6).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0')
}

const UNIT_SERVICE_KEYS: [&str; 14] = [
    "Type",
    "ExecStart",
    "Environment",
    "Restart",
    "RestartSec",
    "UMask",
    "NoNewPrivileges",
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
    "RestrictSUIDSGID",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
];
const UNIT_HARDENING: [(&str, &str); 6] = [
    ("UMask", "0077"),
    ("NoNewPrivileges", "true"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "read-only"),
    ("PrivateTmp", "true"),
    ("RestrictSUIDSGID", "true"),
];
const ENV_FAMILY: [&str; 7] = [
    "EnvironmentFile",
    "PassEnvironment",
    "SetCredential",
    "LoadCredential",
    "LoadCredentialEncrypted",
    "ImportCredential",
    "UnsetEnvironment",
];
const PATH_KEYS: [&str; 3] = ["ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths"];

struct Entry {
    section: String,
    key: String,
    value: String,
}

fn parse_unit(text: &str, f: &mut Codes) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut section: Option<String> = None;
    let mut headers: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if raw.trim_end().ends_with('\\') {
            f.insert("UNIT_SYNTAX");
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest
                .strip_suffix(']')
                .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphabetic()))
            else {
                f.insert("UNIT_SYNTAX");
                continue;
            };
            if !["Unit", "Service", "Install"].contains(&name) || headers.iter().any(|h| h == name)
            {
                f.insert("UNIT_SECTION_NOT_ALLOWED");
            }
            headers.push(name.to_owned());
            section = Some(name.to_owned());
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            f.insert("UNIT_SYNTAX");
            continue;
        };
        let key_ok = key.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && key.bytes().all(|b| b.is_ascii_alphanumeric());
        let Some(sec) = section.clone().filter(|_| key_ok) else {
            f.insert("UNIT_SYNTAX");
            continue;
        };
        let value = value.trim();
        if !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            f.insert("UNIT_SYNTAX");
        }
        if value.contains('%') {
            f.insert("UNIT_SPECIFIER");
        }
        entries.push(Entry {
            section: sec,
            key: key.to_owned(),
            value: value.to_owned(),
        });
    }
    entries
}

struct Unit {
    role: Option<Role>,
    root: Option<String>,
    paths: BTreeMap<&'static str, Vec<String>>,
    codes: Codes,
}

fn analyze_unit(text: &str, expected_home: Option<&str>) -> Unit {
    let mut f = Codes::new();
    let entries = parse_unit(text, &mut f);
    let mut seen: Vec<&str> = Vec::new();
    for e in &entries {
        if seen.contains(&e.key.as_str()) {
            f.insert("UNIT_DUPLICATE_KEY");
        }
        seen.push(&e.key);
        if e.value.is_empty() {
            f.insert("UNIT_EMPTY_VALUE");
        }
        if e.key.starts_with("Exec") && !(e.section == "Service" && e.key == "ExecStart") {
            f.insert("UNIT_EXEC_UNSAFE");
        }
        if ENV_FAMILY.contains(&e.key.as_str()) {
            f.insert("UNIT_ENV_NOT_ALLOWED");
        }
        match e.section.as_str() {
            "Install" => {
                if (e.key.as_str(), e.value.as_str()) != ("WantedBy", "default.target") {
                    f.insert("UNIT_INSTALL_UNSAFE");
                }
            }
            "Unit" if e.key == "Description" => {
                let ok = (1..=120).contains(&e.value.len())
                    && e.value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || " ()._,:/+-".contains(c));
                if !e.value.is_empty() && !ok {
                    f.insert("UNIT_SYNTAX");
                }
            }
            "Service" if UNIT_SERVICE_KEYS.contains(&e.key.as_str()) => {}
            _ => {
                f.insert("UNIT_KEY_NOT_ALLOWED");
            }
        }
    }
    let service: Vec<&Entry> = entries.iter().filter(|e| e.section == "Service").collect();
    let first = |k: &str| {
        service
            .iter()
            .find(|e| e.key == k)
            .map(|e| e.value.as_str())
    };
    if service.is_empty() {
        f.insert("UNIT_EXEC_UNSAFE");
    }
    for (k, want) in UNIT_HARDENING {
        if first(k) != Some(want) {
            f.insert("UNIT_HARDENING_MISSING");
        }
    }
    for (k, want) in [("Type", "simple"), ("Restart", "on-failure")] {
        if first(k).is_some_and(|v| v != want) {
            f.insert("UNIT_VALUE_NOT_ALLOWED");
        }
    }
    if let Some(v) = first("RestartSec") {
        let ok = (1..=4).contains(&v.len())
            && v.bytes().all(|b| b.is_ascii_digit())
            && !v.starts_with('0');
        if !ok {
            f.insert("UNIT_VALUE_NOT_ALLOWED");
        }
    }
    let mut paths: BTreeMap<&'static str, Vec<String>> =
        PATH_KEYS.iter().map(|k| (*k, Vec::new())).collect();
    for e in &service {
        if let Some(k) = PATH_KEYS.iter().find(|k| **k == e.key) {
            if let Some(v) = paths.get_mut(k) {
                v.extend(e.value.split_whitespace().map(str::to_owned));
            }
        }
    }
    let starts: Vec<&Entry> = entries.iter().filter(|e| e.key == "ExecStart").collect();
    let (mut role, mut home) = (None, None);
    if starts.len() != 1 || starts[0].section != "Service" || starts[0].value.is_empty() {
        f.insert("UNIT_EXEC_UNSAFE");
    } else {
        let words: Vec<&str> = starts[0].value.split_whitespace().collect();
        match exec_role(words[0]) {
            Some((r, h)) if argv_ok(r, &h, &words) => {
                role = Some(r);
                home = Some(h);
            }
            _ => {
                f.insert("UNIT_EXEC_UNSAFE");
            }
        }
    }
    for e in entries.iter().filter(|e| e.key == "Environment") {
        let allowed = match (role, &home) {
            (Some(Role::Core), Some(h)) => {
                e.section == "Service"
                    && e.value == format!("ENDORA_OWNER_TOKEN_FILE={h}/core/owner.token")
            }
            _ => false,
        };
        if !allowed {
            f.insert("UNIT_ENV_NOT_ALLOWED");
        }
    }
    if let (Some(r), Some(h)) = (role, &home) {
        let want: BTreeMap<&'static str, Vec<String>> = match r {
            Role::Core => [
                (
                    "ReadWritePaths",
                    vec![format!("{h}/core"), format!("{h}/snapshot")],
                ),
                ("ReadOnlyPaths", vec![]),
                ("InaccessiblePaths", vec![format!("{h}/desk")]),
            ],
            Role::Desk => [
                ("ReadWritePaths", vec![format!("{h}/desk")]),
                ("ReadOnlyPaths", vec![format!("{h}/snapshot")]),
                ("InaccessiblePaths", vec![format!("{h}/core")]),
            ],
        }
        .into_iter()
        .collect();
        if paths != want {
            f.insert("UNIT_SEPARATION");
        }
        if expected_home.is_some_and(|x| x != h) {
            f.insert("UNIT_HOME_MISMATCH");
        }
    }
    Unit {
        role,
        root: home,
        paths,
        codes: f,
    }
}

/// Allowlist validation of a rendered systemd user unit (see the module text). Fixed codes only.
pub fn validate_systemd(text: &str, expected_home: Option<&str>) -> Codes {
    analyze_unit(text, expected_home).codes
}

/// The Core/Desk pair: one home, Core first, each with its own paths, no shared writable path.
pub fn separation_findings(core_text: &str, desk_text: &str) -> Codes {
    let (core, desk) = (analyze_unit(core_text, None), analyze_unit(desk_text, None));
    let shared_rw = core.paths["ReadWritePaths"]
        .iter()
        .any(|p| desk.paths["ReadWritePaths"].contains(p));
    let bad = (core.role, desk.role) != (Some(Role::Core), Some(Role::Desk))
        || core.root != desk.root
        || core.codes.contains("UNIT_SEPARATION")
        || desk.codes.contains("UNIT_SEPARATION")
        || shared_rw;
    if bad {
        Codes::from(["UNIT_SEPARATION"])
    } else {
        Codes::new()
    }
}

/// A property-list value: only the kinds a LaunchAgent here may hold.
#[derive(Debug, PartialEq, Eq)]
enum Plist {
    Dict(Vec<(String, Plist)>),
    Array(Vec<Plist>),
    Str(String),
    Int(i64),
    Bool(bool),
}

/// The tags of a restricted XML property list: the prolog and comments are skipped and the `plist`
/// wrapper is kept as `plist` and `/plist` for [`parse_plist`] to frame; `dict`, `array`, `key`, `string`, `integer`, `true` and `false` are read; anything else
/// (an entity, an attribute, CDATA, another element) is malformed. Paths here cannot hold `&` or `<`.
fn plist_tokens(text: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = text;
    loop {
        let start = rest.find('<');
        let Some(start) = start else {
            return rest.trim().is_empty().then_some(out);
        };
        let between = &rest[..start];
        if !between.trim().is_empty() {
            out.push(format!("TEXT:{between}"));
        }
        rest = &rest[start..];
        if let Some(after) = rest.strip_prefix("<!--") {
            let end = after.find("-->")?;
            rest = &after[end + 3..];
            continue;
        }
        let end = rest.find('>')?;
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        if tag.starts_with("?xml ") || tag.starts_with("!DOCTYPE plist ") {
            continue;
        }
        if tag == "plist version=\"1.0\"" {
            out.push("plist".to_owned());
            continue;
        }
        if tag == "/plist" {
            out.push("/plist".to_owned());
            continue;
        }
        let allowed = [
            "dict", "/dict", "array", "/array", "key", "/key", "string", "/string", "integer",
            "/integer", "true/", "false/",
        ];
        if !allowed.contains(&tag) {
            return None;
        }
        out.push(tag.to_owned());
    }
}

fn plist_value(tokens: &[String], at: &mut usize) -> Option<Plist> {
    let t = tokens.get(*at)?.clone();
    *at += 1;
    let text_in = |at: &mut usize, close: &str| -> Option<String> {
        let mut s = String::new();
        if let Some(x) = tokens.get(*at).and_then(|x| x.strip_prefix("TEXT:")) {
            s = x.to_owned();
            *at += 1;
        }
        if tokens.get(*at)?.as_str() != close {
            return None;
        }
        *at += 1;
        (!s.contains('&')).then_some(s)
    };
    match t.as_str() {
        "true/" => Some(Plist::Bool(true)),
        "false/" => Some(Plist::Bool(false)),
        "string" => text_in(at, "/string").map(Plist::Str),
        "integer" => text_in(at, "/integer")?.trim().parse().ok().map(Plist::Int),
        "array" => {
            let mut v = Vec::new();
            while tokens.get(*at)?.as_str() != "/array" {
                v.push(plist_value(tokens, at)?);
            }
            *at += 1;
            Some(Plist::Array(v))
        }
        "dict" => {
            let mut v: Vec<(String, Plist)> = Vec::new();
            while tokens.get(*at)?.as_str() != "/dict" {
                if tokens.get(*at)?.as_str() != "key" {
                    return None;
                }
                *at += 1;
                let k = text_in(at, "/key")?;
                if v.iter().any(|(n, _)| *n == k) {
                    return None;
                }
                let value = plist_value(tokens, at)?;
                v.push((k, value));
            }
            *at += 1;
            Some(Plist::Dict(v))
        }
        _ => None,
    }
}

fn parse_plist(text: &str) -> Option<Vec<(String, Plist)>> {
    let all = plist_tokens(text)?;
    // The `plist` wrapper frames the document exactly once: first and last token, nowhere else (a
    // stray wrapper tag inside is not a value, so `plist_value` refuses it).
    let tokens = all.strip_prefix(&["plist".to_owned()])?;
    let tokens = tokens.strip_suffix(&["/plist".to_owned()])?;
    let mut at = 0;
    let Plist::Dict(d) = plist_value(tokens, &mut at)? else {
        return None;
    };
    (at == tokens.len()).then_some(d)
}

const PLIST_KEYS: [&str; 12] = [
    "Label",
    "Disabled",
    "ProgramArguments",
    "EnvironmentVariables",
    "WorkingDirectory",
    "StandardOutPath",
    "StandardErrorPath",
    "RunAtLoad",
    "KeepAlive",
    "ProcessType",
    "Umask",
    "ThrottleInterval",
];

fn safe_arg(a: &str) -> bool {
    !a.is_empty()
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/+:=-".contains(c))
        && ![
            "sh",
            "bash",
            "zsh",
            "dash",
            "-c",
            "/bin/sh",
            "/bin/bash",
            "/usr/bin/env",
        ]
        .contains(&a)
}

/// Allowlist validation of a rendered LaunchAgent (see the module text). Fixed codes only.
pub fn validate_launchd(text: &str, expected_home: Option<&str>) -> Codes {
    let mut f = Codes::new();
    let Some(doc) = parse_plist(text) else {
        f.insert("PLIST_MALFORMED");
        return f;
    };
    let get = |k: &str| doc.iter().find(|(n, _)| n == k).map(|(_, v)| v);
    if get("Disabled") != Some(&Plist::Bool(true)) {
        f.insert("PLIST_NOT_DISABLED");
    }
    if doc.iter().any(|(k, _)| !PLIST_KEYS.contains(&k.as_str())) {
        f.insert("PLIST_KEY_NOT_ALLOWED");
    }
    if get("Umask") != Some(&Plist::Int(63)) {
        f.insert("PLIST_UMASK");
    }
    let mut role_home: Option<(Role, String)> = None;
    match get("ProgramArguments") {
        Some(Plist::Array(items)) if !items.is_empty() => {
            let args: Option<Vec<&str>> = items
                .iter()
                .map(|i| match i {
                    Plist::Str(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect();
            match args {
                Some(args) => {
                    match exec_role(args[0]) {
                        Some((r, h)) => {
                            if !argv_ok(r, &h, &args) {
                                f.insert("PLIST_ARG_UNSAFE");
                            }
                            role_home = Some((r, h));
                        }
                        None => {
                            f.insert("PLIST_PROGRAM_NOT_IN_HOME");
                        }
                    }
                    if args.iter().any(|a| !safe_arg(a)) {
                        f.insert("PLIST_ARG_UNSAFE");
                    }
                }
                None => {
                    f.insert("PLIST_PROGRAM_NOT_IN_HOME");
                }
            }
        }
        _ => {
            f.insert("PLIST_PROGRAM_NOT_IN_HOME");
        }
    }
    let env = get("EnvironmentVariables");
    match (&role_home, env) {
        (_, None) => {}
        (Some((Role::Core, h)), Some(Plist::Dict(vars))) => {
            for (k, v) in vars {
                if k != "ENDORA_OWNER_TOKEN_FILE" {
                    f.insert("PLIST_ENV_NOT_ALLOWED");
                } else if *v != Plist::Str(format!("{h}/core/owner.token")) {
                    f.insert("PLIST_ENV_NOT_A_PATH");
                }
            }
        }
        _ => {
            // The Desk gets no environment at all, not even an empty one.
            f.insert("PLIST_ENV_NOT_ALLOWED");
        }
    }
    if let Some((r, h)) = &role_home {
        let name = if *r == Role::Core { "core" } else { "desk" };
        if PLIST_KEYS
            .iter()
            .filter(|k| **k != "EnvironmentVariables")
            .any(|k| get(k).is_none())
        {
            f.insert("PLIST_KEY_MISSING");
        }
        if get("Label") != Some(&Plist::Str(format!("local.endora.{name}"))) {
            f.insert("PLIST_LABEL");
        }
        for (k, want) in [
            ("WorkingDirectory", format!("{h}/{name}")),
            ("StandardOutPath", format!("{h}/logs/{name}.out.log")),
            ("StandardErrorPath", format!("{h}/logs/{name}.err.log")),
        ] {
            if get(k).is_some_and(|v| *v != Plist::Str(want)) {
                f.insert("PLIST_PATH_MISMATCH");
            }
        }
        let throttle_ok = match get("ThrottleInterval") {
            None => true,
            Some(Plist::Int(n)) => (1..=3600).contains(n),
            Some(_) => false,
        };
        let keep = Plist::Dict(vec![("SuccessfulExit".to_owned(), Plist::Bool(false))]);
        if get("RunAtLoad") != Some(&Plist::Bool(true))
            || get("ProcessType") != Some(&Plist::Str("Background".to_owned()))
            || get("KeepAlive") != Some(&keep)
            || !throttle_ok
        {
            f.insert("PLIST_VALUE_NOT_ALLOWED");
        }
        if expected_home.is_some_and(|x| x != h) {
            f.insert("PLIST_HOME_MISMATCH");
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "/srv/endora";

    fn core() -> String {
        render("systemd-core.service", H).unwrap()
    }
    fn desk() -> String {
        render("systemd-desk.service", H).unwrap()
    }

    #[test]
    fn the_rendered_units_validate_and_separate() {
        for name in SYSTEMD_NAMES.iter().chain(LAUNCHD_NAMES.iter()) {
            let t = render(name, H).unwrap();
            assert!(
                validate_file(name, &t, Some(H)).is_empty(),
                "{name}: {:?}",
                validate_file(name, &t, Some(H))
            );
            assert!(
                validate_file(name, &t, Some("/srv/other"))
                    .iter()
                    .any(|c| c.ends_with("HOME_MISMATCH"))
            );
        }
        assert!(separation_findings(&core(), &desk()).is_empty());
        assert!(!separation_findings(&desk(), &core()).is_empty());
        assert!(render("other.service", H).is_none());
        // The units name no service manager command and the Linux contingency is stated.
        for t in [core(), desk()] {
            assert!(t.contains("unprivileged user namespaces"));
        }
    }

    #[test]
    fn every_systemd_bypass_is_refused() {
        let token_env = format!("Environment=ENDORA_OWNER_TOKEN_FILE={H}/core/owner.token\n");
        let cases: Vec<(String, &str)> = vec![
            (
                desk().replace("[Install]", "InaccessiblePaths=\n[Install]"),
                "UNIT_EMPTY_VALUE",
            ),
            (
                core().replace("[Install]", "NoNewPrivileges=false\n[Install]"),
                "UNIT_DUPLICATE_KEY",
            ),
            (
                core().replace("[Install]", "ProtectSystem=no\n[Install]"),
                "UNIT_DUPLICATE_KEY",
            ),
            (
                core().replace("[Install]", "UMask=0000\n[Install]"),
                "UNIT_DUPLICATE_KEY",
            ),
            (
                desk().replace("[Install]", &format!("{token_env}[Install]")),
                "UNIT_ENV_NOT_ALLOWED",
            ),
            (
                core()
                    .replace("NoNewPrivileges=true\n", "")
                    .replace("[Unit]\n", "[Unit]\nNoNewPrivileges=true\n"),
                "UNIT_HARDENING_MISSING",
            ),
            (
                core().replace("[Install]", "BindPaths=/\n[Install]"),
                "UNIT_KEY_NOT_ALLOWED",
            ),
            (
                core().replace("[Install]", "User=root\n[Install]"),
                "UNIT_KEY_NOT_ALLOWED",
            ),
            (
                core().replace("[Install]", "LoadCredentialEncrypted=x\n[Install]"),
                "UNIT_ENV_NOT_ALLOWED",
            ),
            (
                core().replace("ExecStart=", "ExecStart=-"),
                "UNIT_EXEC_UNSAFE",
            ),
            (
                core().replace("[Install]", "ExecStartPre=/bin/sh\n[Install]"),
                "UNIT_EXEC_UNSAFE",
            ),
            (
                core().replace("[Install]", "[Service]\n[Install]"),
                "UNIT_SECTION_NOT_ALLOWED",
            ),
            (
                core().replace("[Install]", "[Socket]\n[Install]"),
                "UNIT_SECTION_NOT_ALLOWED",
            ),
            (
                core().replace(
                    &format!("ReadWritePaths={H}/core {H}/snapshot"),
                    &format!("ReadWritePaths={H}/snapshot {H}/core"),
                ),
                "UNIT_SEPARATION",
            ),
            (
                core().replace("RestartSec=30", "RestartSec=0"),
                "UNIT_VALUE_NOT_ALLOWED",
            ),
            (
                core().replace("Type=simple", "Type=forking"),
                "UNIT_VALUE_NOT_ALLOWED",
            ),
            (
                core().replace("serve --every 60", "serve --every 60 %h"),
                "UNIT_SPECIFIER",
            ),
            (
                core().replace("WantedBy=default.target", "WantedBy=multi-user.target"),
                "UNIT_INSTALL_UNSAFE",
            ),
            (
                core().replace("Restart=on-failure", "Restart=on-failure \\"),
                "UNIT_SYNTAX",
            ),
            (
                core().replace("Description=Endora Core", "Description=Endora Core\u{e9}"),
                "UNIT_SYNTAX",
            ),
            (core().replace(H, "/srv/a/../b"), "UNIT_EXEC_UNSAFE"),
            (
                core().replace("serve --every 60", "serve --every 060"),
                "UNIT_EXEC_UNSAFE",
            ),
            (
                desk().replace("--config", "--listen 0.0.0.0:1 --config"),
                "UNIT_EXEC_UNSAFE",
            ),
        ];
        for (text, want) in &cases {
            let got = validate_systemd(text, Some(H));
            assert!(got.contains(want), "{want}: {got:?}");
        }
    }

    #[test]
    fn every_launchd_bypass_is_refused() {
        let c = render("launchd-core.plist", H).unwrap();
        let d = render("launchd-desk.plist", H).unwrap();
        let env = format!(
            "<key>EnvironmentVariables</key>\n  <dict>\n    <key>ENDORA_OWNER_TOKEN_FILE</key>\n    <string>{H}/core/owner.token</string>\n  </dict>\n  <key>WorkingDirectory</key>"
        );
        let cases: Vec<(String, &str)> = vec![
            (
                d.replacen("<key>WorkingDirectory</key>", &env, 1),
                "PLIST_ENV_NOT_ALLOWED",
            ),
            (
                d.replacen(
                    "<key>WorkingDirectory</key>",
                    "<key>EnvironmentVariables</key>\n<dict>\n</dict>\n<key>WorkingDirectory</key>",
                    1,
                ),
                "PLIST_ENV_NOT_ALLOWED",
            ),
            (
                c.replace(
                    "<key>Disabled</key>\n  <true/>",
                    "<key>Disabled</key>\n  <false/>",
                ),
                "PLIST_NOT_DISABLED",
            ),
            (
                c.replace("<integer>63</integer>", "<integer>0</integer>"),
                "PLIST_UMASK",
            ),
            (
                c.replace(
                    "<key>Umask</key>",
                    "<key>UserName</key>\n  <string>root</string>\n  <key>Umask</key>",
                ),
                "PLIST_KEY_NOT_ALLOWED",
            ),
            (
                c.replace(&format!("{H}/core/owner.token"), "secret-value"),
                "PLIST_ENV_NOT_A_PATH",
            ),
            (
                c.replace("local.endora.core", "local.endora.desk"),
                "PLIST_LABEL",
            ),
            (
                c.replace("<string>serve</string>", "<string>sh</string>"),
                "PLIST_ARG_UNSAFE",
            ),
            (
                c.replace(&format!("{H}/bin/endora-foundation"), "/bin/sh"),
                "PLIST_PROGRAM_NOT_IN_HOME",
            ),
            (
                c.replace(&format!("{H}/logs/core.out.log"), "/tmp/out.log"),
                "PLIST_PATH_MISMATCH",
            ),
            (
                c.replace(
                    "<string>Background</string>",
                    "<string>Interactive</string>",
                ),
                "PLIST_VALUE_NOT_ALLOWED",
            ),
            (
                c.replace(
                    "<string>local.endora.core</string>",
                    "<string>a&amp;b</string>",
                ),
                "PLIST_MALFORMED",
            ),
            (c.replace("<dict>", "<dict foo=\"1\">"), "PLIST_MALFORMED"),
            // The `plist` wrapper must frame the document exactly once (N4).
            (c.replace("<plist version=\"1.0\">", ""), "PLIST_MALFORMED"),
            (c.replace("</plist>", ""), "PLIST_MALFORMED"),
            (
                c.replace("<dict>", "<plist version=\"1.0\">\n<dict>"),
                "PLIST_MALFORMED",
            ),
            (
                c.replace("</plist>", "</plist>\n</plist>"),
                "PLIST_MALFORMED",
            ),
            (
                c.replace(
                    "<key>Label</key>",
                    "<key>Label</key>\n  <string>x</string>\n  <key>Label</key>",
                ),
                "PLIST_MALFORMED",
            ),
            (c.replace(H, "/srv/other"), "PLIST_HOME_MISMATCH"),
        ];
        for (text, want) in &cases {
            let got = validate_launchd(text, Some(H));
            assert!(got.contains(want), "{want}: {got:?}");
        }
    }
}
