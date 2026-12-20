//! `endora-desk --check-config FILE --json` (work #311, Slice 9a): the Desk validates its own config
//! with its own parser, binds nothing, opens no database and prints one JSON line of schema
//! `desk-config-v1`. The foundation's `doctor` runs this mode; it never carries a copy of the grammar.

use std::path::{Path, PathBuf};
use std::process::Command;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("check-config-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn check(file: &Path) -> (Option<i32>, serde_json::Value, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .arg("--check-config")
        .arg(file)
        .arg("--json")
        .env_clear()
        .output()
        .unwrap();
    let out = String::from_utf8(o.stdout).expect("ASCII output");
    assert!(out.is_ascii(), "{out}");
    assert_eq!(out.lines().count(), 1, "one line: {out}");
    let doc: serde_json::Value = serde_json::from_str(out.trim()).expect("one JSON line");
    (
        o.status.code(),
        doc,
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn write(d: &Path, text: &str) -> PathBuf {
    let p = d.join("desk.conf");
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn a_valid_config_is_ok_with_its_values_and_nothing_is_opened_or_bound() {
    let d = dir("ok");
    let snap = d.join("snapshot.json");
    let db = d.join("desk.db");
    let text = format!(
        "# a comment\nsnapshot {}\ndb {}\nlisten 127.0.0.1:10002\nadvisor shadow\nmodel ollama-1 127.0.0.1:11434 small-model\n",
        snap.display(),
        db.display()
    );
    let (code, doc, err) = check(&write(&d, &text));
    assert_eq!(code, Some(0), "{doc} {err}");
    assert_eq!(doc["schema"], "desk-config-v1");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["snapshot"], snap.to_str().unwrap());
    assert_eq!(doc["db"], db.to_str().unwrap());
    assert_eq!(doc["listen"], "127.0.0.1:10002");
    assert_eq!(doc["model_count"], 1);
    assert_eq!(doc["owner_lines"], false);
    assert!(doc["envelope_dir"].is_null());
    // No database was created and nothing else appeared beside the config.
    assert!(!db.exists(), "the check opened the database");
    let names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["desk.conf".to_owned()]);
}

#[test]
fn every_refusal_is_a_fixed_code_with_a_line_number_and_never_echoes_the_file() {
    let d = dir("refused");
    let base = "snapshot /srv/endora/snapshot/snapshot.json\ndb /srv/endora/desk/desk.db\n";
    let cases: &[(&str, &str, Option<u64>)] = &[
        (
            "snapshot /a\nsnapshot /b\ndb /c\n",
            "CONF_DUPLICATE",
            Some(2),
        ),
        (
            "snapshot /a\ndb /c\nsnapshot-file /x\n",
            "CONF_UNKNOWN_LINE",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nowner-foo on\n",
            "CONF_UNKNOWN_LINE",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nowner-submit\n",
            "CONF_UNKNOWN_LINE",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nadvisor loud\n",
            "CONF_ADVISOR_VALUE",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nstale-seconds 0\n",
            "CONF_NUMBER",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\npoll-seconds -1\n",
            "CONF_NUMBER",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nenvelope-dir relative/dir\n",
            "CONF_ENVELOPE_PATH",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nmodel m 192.0.2.10:8080 x\n",
            "CONF_MODEL_ENDPOINT",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nmodel m 127.0.0.1:8080 x loud\n",
            "CONF_MODEL_OPTION",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nmodel m 127.0.0.1:8080 x no-thinking no-thinking\n",
            "CONF_MODEL_OPTION",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nvalidated ghost\n",
            "CONF_VALIDATED_GHOST",
            None,
        ),
        ("db /c\n", "CONF_REQUIRED_MISSING", None),
        (
            "snapshot /a\ndb /c\nlisten 0.0.0.0:10002\n",
            "CONF_LISTEN_NOT_LOOPBACK",
            Some(3),
        ),
        (
            "snapshot /a\ndb /c\nlisten 127.0.0.1\n",
            "CONF_LISTEN_FORMAT",
            Some(3),
        ),
    ];
    for (text, want, line) in cases {
        let (code, doc, _) = check(&write(&d, text));
        assert_eq!(code, Some(1), "{text:?}: {doc}");
        assert_eq!(doc["schema"], "desk-config-v1", "{text:?}");
        assert_eq!(doc["ok"], false, "{text:?}");
        assert_eq!(doc["code"], *want, "{text:?}: {doc}");
        match line {
            Some(n) => assert_eq!(doc["line"].as_u64(), Some(*n), "{text:?}: {doc}"),
            None => assert!(doc["line"].is_null(), "{text:?}: {doc}"),
        }
        let shown = doc.to_string();
        for leaked in ["192.0.2.10", "ghost", "relative", "loud", "/srv"] {
            assert!(
                !shown.contains(leaked),
                "{text:?} echoed `{leaked}`: {shown}"
            );
        }
    }
    // The base itself is fine (the cases above are what break it).
    let (code, doc, _) = check(&write(&d, base));
    assert_eq!(code, Some(0), "{doc}");
}

/// A complete Slice 6 (`owner-submit on`) config, the same shape `tests/owner_config.rs` certifies.
const OWNER_BASE: &str =
    "snapshot /srv/desk/snapshot.json\ndb /srv/desk/desk.db\nallow-login owner@example.com\n";

fn owner_on(extra: &str) -> String {
    format!(
        "{OWNER_BASE}owner-submit on\nowner-login owner@example.com\nowner-origin https://desk.example.com:10002\n\
         owner-profile sandbox-roster/py-unittest\nowner-inbox /srv/desk/inbox\nowner-spool /srv/tasks/spool\n\
         owner-receipts /srv/tasks/receipts\n{extra}"
    )
}

fn without(text: &str, word: &str) -> String {
    text.lines()
        .filter(|l| !l.starts_with(&format!("{word} ")))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// Slice 6 is on `origin/main`: `owner-*` lines are Desk grammar, not unknown lines (work #311, B2).
#[test]
fn slice_6_owner_lines_are_valid_and_reported_in_owner_lines() {
    let d = dir("owner-ok");
    let cases = [
        owner_on(""),
        owner_on("owner-deny internal-host\n"),
        format!("{OWNER_BASE}owner-submit off\n"),
        format!("{OWNER_BASE}owner-inbox /srv/desk/inbox\n"),
    ];
    for text in &cases {
        let (code, doc, err) = check(&write(&d, text));
        assert_eq!(code, Some(0), "{text:?}: {doc} {err}");
        assert_eq!(doc["ok"], true, "{text:?}: {doc}");
        assert_eq!(doc["owner_lines"], true, "{text:?}: {doc}");
        assert_eq!(doc["snapshot"], "/srv/desk/snapshot.json");
        let shown = doc.to_string();
        for leaked in [
            "example.com",
            "sandbox-roster",
            "internal-host",
            "/srv/tasks",
        ] {
            assert!(
                !shown.contains(leaked),
                "{text:?} echoed `{leaked}`: {shown}"
            );
        }
    }
    // No owner line at all stays `false` (the read-only Desk).
    let (_, doc, _) = check(&write(&d, OWNER_BASE));
    assert_eq!(doc["owner_lines"], false, "{doc}");
}

/// Every Slice 6 refusal is one of the eight `CONF_OWNER_*` codes doctor knows, with the line number
/// when the line is at fault, and never echoes a login, an origin, a profile or a path.
#[test]
fn slice_6_owner_refusals_are_fixed_conf_owner_codes_with_a_line_number_and_no_echo() {
    let d = dir("owner-refused");
    let with = |extra: &str| format!("{OWNER_BASE}{extra}");
    let no_origin = without(&owner_on(""), "owner-origin");
    let bad_origin = owner_on("").replace("https://desk", "http://desk");
    let bad_profile = owner_on("owner-profile ../x\n");
    let bad_login = owner_on("").replace("owner@example.com", "nobody");
    let cases: Vec<(String, &str, Option<u64>)> = vec![
        (with("owner-submit maybe\n"), "CONF_OWNER_SUBMIT", Some(4)),
        (
            with("owner-submit on\nowner-submit off\n"),
            "CONF_OWNER_SUBMIT",
            Some(5),
        ),
        (
            with("owner-login a@example.com\nowner-login a@example.com\n"),
            "CONF_OWNER_LOGIN",
            Some(5),
        ),
        (
            with("owner-origin https://a.example.com\nowner-origin https://b.example.com\n"),
            "CONF_OWNER_ORIGIN",
            Some(5),
        ),
        (
            with("owner-profile x/y\nowner-profile x/y\n"),
            "CONF_OWNER_PROFILE",
            Some(5),
        ),
        (
            with("owner-inbox relative/dir\n"),
            "CONF_OWNER_INBOX",
            Some(4),
        ),
        (
            with("owner-inbox /a\nowner-inbox /b\n"),
            "CONF_OWNER_INBOX",
            Some(5),
        ),
        (
            with("owner-spool relative/dir\n"),
            "CONF_OWNER_SPOOL",
            Some(4),
        ),
        (
            with("owner-receipts relative/dir\n"),
            "CONF_OWNER_RECEIPTS",
            Some(4),
        ),
        (
            with("owner-step-up-sha256 abc\nowner-step-up-sha256 abc\n"),
            "CONF_DUPLICATE",
            Some(5),
        ),
        (with("owner-submit on\n"), "CONF_OWNER_INCOMPLETE", None),
        (no_origin, "CONF_OWNER_INCOMPLETE", None),
        (
            owner_on("owner-login second@example.com\n"),
            "CONF_OWNER_INCOMPLETE",
            None,
        ),
        (bad_origin, "CONF_OWNER_ORIGIN", None),
        (bad_profile, "CONF_OWNER_PROFILE", None),
        (bad_login, "CONF_OWNER_LOGIN", None),
    ];
    for (text, want, line) in &cases {
        let (code, doc, _) = check(&write(&d, text));
        assert_eq!(code, Some(1), "{text:?}: {doc}");
        assert_eq!(doc["ok"], false, "{text:?}");
        assert_eq!(doc["code"], *want, "{text:?}: {doc}");
        match line {
            Some(n) => assert_eq!(doc["line"].as_u64(), Some(*n), "{text:?}: {doc}"),
            None => assert!(doc["line"].is_null(), "{text:?}: {doc}"),
        }
        let shown = doc.to_string();
        for leaked in [
            "example.com",
            "relative",
            "nobody",
            "sandbox",
            "desk.example",
        ] {
            assert!(
                !shown.contains(leaked),
                "{text:?} echoed `{leaked}`: {shown}"
            );
        }
    }
}

#[test]
fn an_unreadable_or_non_utf8_file_is_a_fixed_code_and_the_path_is_never_printed() {
    let d = dir("unreadable");
    let missing = d.join("no-such.conf");
    let (code, doc, err) = check(&missing);
    assert_eq!(code, Some(1));
    assert_eq!(doc["code"], "CONF_UNREADABLE");
    assert!(!doc.to_string().contains("no-such"), "{doc}");
    assert!(!err.contains("no-such"), "{err}");
    let bad = d.join("bad.conf");
    std::fs::write(&bad, b"snapshot /a\ndb /\xff\n").unwrap();
    let (code, doc, _) = check(&bad);
    assert_eq!(code, Some(1));
    assert_eq!(doc["code"], "CONF_ENCODING");
}

#[test]
fn the_check_mode_takes_exactly_its_own_words() {
    let d = dir("words");
    let p = write(&d, "snapshot /a\ndb /c\n");
    for args in [
        vec!["--check-config"],
        vec!["--check-config", p.to_str().unwrap()],
        vec![
            "--check-config",
            p.to_str().unwrap(),
            "--json",
            "--listen",
            "127.0.0.1:1",
        ],
        vec![
            "--config",
            p.to_str().unwrap(),
            "--check-config",
            p.to_str().unwrap(),
            "--json",
        ],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}: nothing on stdout");
    }
    let help = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&help.stdout).contains("--check-config FILE --json"));
}
