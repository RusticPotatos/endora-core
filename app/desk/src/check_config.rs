//! `endora-desk --check-config FILE --json` (work #311, Slice 9a): the Desk checks its own config
//! with its own parser ([`parse_config`] and [`resolve_listen`]) and answers with one JSON line of
//! schema `desk-config-v1`. It binds nothing and opens no database. A refusal carries a fixed
//! `CONF_` code and a line number, never the file's text or its path, so a caller (the foundation's
//! `doctor`) can show it without echoing anything it read. This keeps one grammar in one place: the
//! foundation never carries a copy of it and never depends on this crate (ADR 0155).

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::config::{parse_config, resolve_listen};

/// The schema name of the answer.
pub const SCHEMA: &str = "desk-config-v1";

/// The answer for a config's bytes: one JSON line (ASCII, keys sorted) and the exit code (0 ok, 1
/// refused).
#[must_use]
pub fn check_config_bytes(bytes: &[u8]) -> (String, u8) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return refused("CONF_ENCODING", None);
    };
    let cfg = match parse_config(text) {
        Ok(cfg) => cfg,
        Err(why) => return refused(code_of(&why), line_of(&why)),
    };
    if let Err(why) = resolve_listen(&cfg.listen) {
        return refused(listen_code(&why), listen_line(text));
    }
    let path = |p: &std::path::Path| Value::String(p.to_string_lossy().into_owned());
    let doc = json!({
        "schema": SCHEMA,
        "ok": true,
        "snapshot": path(&cfg.snapshot),
        "db": path(&cfg.db),
        "listen": cfg.listen,
        "model_count": cfg.models.len(),
        // Slice 6 (work #267): true when the file holds any `owner-*` line, `off` included.
        "owner_lines": cfg.owner.is_some(),
        "envelope_dir": cfg.envelope_dir.as_deref().map_or(Value::Null, path),
    });
    (ascii_line(&doc), 0)
}

/// The answer when the file cannot be read (its path and the error text are never shown).
#[must_use]
pub fn unreadable() -> (String, u8) {
    refused("CONF_UNREADABLE", None)
}

fn refused(code: &str, line: Option<u64>) -> (String, u8) {
    let doc = json!({ "schema": SCHEMA, "ok": false, "code": code, "line": line });
    (ascii_line(&doc), 1)
}

/// `config line N: ...` gives N; a whole-file refusal has no line.
fn line_of(why: &str) -> Option<u64> {
    why.strip_prefix("config line ")?
        .split(':')
        .next()?
        .parse()
        .ok()
}

/// The fixed code for one of [`parse_config`]'s refusals. Every branch is pinned by a vector in
/// `tests/check_config.rs`, so a reworded message fails the build instead of drifting silently.
fn code_of(why: &str) -> &'static str {
    let rest = why.split_once(": ").map_or(why, |(_, r)| r);
    if let Some(code) = owner_code(rest) {
        code
    } else if rest.contains("model option") || rest.contains("unknown model option") {
        "CONF_MODEL_OPTION"
    } else if rest.contains("is given twice") {
        "CONF_DUPLICATE"
    } else if rest.starts_with("advisor is") {
        "CONF_ADVISOR_VALUE"
    } else if rest.contains("is a number from 1") {
        "CONF_NUMBER"
    } else if rest.starts_with("envelope-dir") {
        "CONF_ENVELOPE_PATH"
    } else if rest.starts_with("cannot read") {
        "CONF_UNKNOWN_LINE"
    } else if why.contains("is required") {
        "CONF_REQUIRED_MISSING"
    } else if why.contains("names no `model") {
        "CONF_VALIDATED_GHOST"
    } else if rest.starts_with("model `") {
        "CONF_MODEL_ENDPOINT"
    } else {
        "CONF_INVALID"
    }
}

/// The fixed code for one of Slice 6's `owner-*` refusals (work #267), or none when `rest` is not
/// one. A line the grammar does not know (`cannot read ...`) stays `CONF_UNKNOWN_LINE`. A message
/// about an `owner-step-up-sha256` or `owner-deny` line keeps the generic code it already had.
fn owner_code(rest: &str) -> Option<&'static str> {
    if rest.starts_with("cannot read") {
        return None;
    }
    if rest.starts_with("`owner-submit on` needs") || rest.starts_with("every `owner-login` must") {
        return Some("CONF_OWNER_INCOMPLETE");
    }
    if let Some(field) = rest.strip_prefix("the owner settings are not valid (") {
        return Some(match field.trim_end_matches(')') {
            "owner_logins" => "CONF_OWNER_LOGIN",
            "origin" | "host" => "CONF_OWNER_ORIGIN",
            "profiles" => "CONF_OWNER_PROFILE",
            _ => "CONF_INVALID",
        });
    }
    const WORDS: [(&str, &str); 7] = [
        ("owner-submit", "CONF_OWNER_SUBMIT"),
        ("owner-login", "CONF_OWNER_LOGIN"),
        ("owner-origin", "CONF_OWNER_ORIGIN"),
        ("owner-profile", "CONF_OWNER_PROFILE"),
        ("owner-inbox", "CONF_OWNER_INBOX"),
        ("owner-spool", "CONF_OWNER_SPOOL"),
        ("owner-receipts", "CONF_OWNER_RECEIPTS"),
    ];
    WORDS
        .iter()
        .find(|(w, _)| {
            rest.starts_with(w)
                || rest.starts_with(&format!("an {w} "))
                || rest.starts_with(&format!("`{w}` "))
        })
        .map(|(_, code)| *code)
}

fn listen_code(why: &str) -> &'static str {
    if why.contains("not a loopback address") {
        "CONF_LISTEN_NOT_LOOPBACK"
    } else if why.contains("does not resolve") {
        "CONF_LISTEN_UNRESOLVED"
    } else {
        "CONF_LISTEN_FORMAT"
    }
}

/// The line of the `listen` setting, the same way the parser splits lines; none when the default
/// address was used.
fn listen_line(text: &str) -> Option<u64> {
    text.lines()
        .position(|raw| {
            raw.split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .next()
                == Some("listen")
        })
        .and_then(|n| u64::try_from(n + 1).ok())
}

/// One line of JSON with every character outside ASCII escaped (`\uXXXX`, surrogate pairs above the
/// basic plane), so the answer is plain ASCII whatever a path holds.
fn ascii_line(doc: &Value) -> String {
    let raw = doc.to_string();
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{u:04x}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_ascii_paths_are_escaped_and_the_line_parses_back() {
        let (line, code) =
            check_config_bytes("snapshot /d\u{e9}j\u{e0}/s.json\ndb /\u{1f600}/d.db\n".as_bytes());
        assert_eq!(code, 0);
        assert!(line.is_ascii(), "{line}");
        let back: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(back["snapshot"], "/d\u{e9}j\u{e0}/s.json");
        assert_eq!(back["db"], "/\u{1f600}/d.db");
    }

    #[test]
    fn the_listen_line_is_found_like_the_parser_finds_it() {
        assert_eq!(listen_line("# c\n  listen 0.0.0.0:1 # x\n"), Some(2));
        assert_eq!(listen_line("snapshot /a\n"), None);
    }
}
