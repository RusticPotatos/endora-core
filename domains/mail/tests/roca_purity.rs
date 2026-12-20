//! Slice 7f Part 1 (work #323): the mail context's `domain` stays pure (ROCA, ADR 0050). Every
//! file under `domains/mail/src/domain/` is read as text and must name no HTTP, SMTP, file
//! system, SQLite, process, clock or environment crate or module; the new Slice 7f modules may
//! import only `std`, their siblings, `endora_kernel`, `mail_parser` (a pure parser, the crate's
//! ADR 0097 choice) and `serde_json`. The quarantine has no sender, submission or policy-write
//! port, and the calendar source has exactly one, read-only, method.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: [&str; 24] = [
    "std::fs",
    "std::net",
    "std::process",
    "std::env",
    "std::io",
    "std::thread",
    "std::time",
    "SystemTime",
    "Instant",
    "rusqlite",
    "endora_persistence",
    "reqwest",
    "hyper",
    "tokio",
    "ureq",
    "lettre",
    "smtp",
    "Smtp",
    "SMTP",
    "TcpStream",
    "UdpSocket",
    "File::",
    "Command::",
    "regex",
];

const NEW_MODULES: [&str; 8] = [
    "quarantine.rs",
    "quarantine/attachment.rs",
    "quarantine/html.rs",
    "quarantine/route.rs",
    "quarantine/text.rs",
    "availability.rs",
    "outreach_scrub.rs",
    "../domain.rs",
];

fn domain_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("domain")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("domain dir")
        .map(|e| e.expect("entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// The code of a file: each line up to a `//` comment (a URL's `//` cuts a line short, which
/// only ever hides text from this check's own needles, never adds a hit).
fn code_of(text: &str) -> String {
    text.lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn all_domain_files() -> Vec<PathBuf> {
    let mut files = vec![domain_dir().with_extension("rs")];
    rust_files(&domain_dir(), &mut files);
    files
}

#[test]
fn the_mail_domain_names_no_io_clock_environment_or_vendor_crate() {
    let files = all_domain_files();
    assert!(files.len() >= 10, "found {} files", files.len());
    let mut hits = Vec::new();
    for path in &files {
        if path.ends_with("tests.rs") {
            continue;
        }
        let code = code_of(&fs::read_to_string(path).expect("readable"));
        for needle in FORBIDDEN {
            if code.contains(needle) {
                hits.push(format!("{}: {needle}", path.display()));
            }
        }
    }
    assert!(hits.is_empty(), "impure domain: {hits:#?}");
}

#[test]
fn the_slice_7f_modules_import_only_std_siblings_the_kernel_the_parser_and_json() {
    let allowed = [
        "std",
        "super",
        "crate",
        "self",
        "endora_kernel",
        "mail_parser",
        "serde_json",
    ];
    for module in NEW_MODULES {
        let path = domain_dir().join(module);
        let code = code_of(&fs::read_to_string(&path).expect("module exists"));
        for line in code.lines() {
            let line = line.trim_start();
            let Some(rest) = line
                .strip_prefix("use ")
                .or_else(|| line.strip_prefix("pub use "))
            else {
                continue;
            };
            let root = rest.split([':', ';', ' ', '{']).next().unwrap_or_default();
            let siblings = [
                "attachment",
                "html",
                "route",
                "text",
                "bills",
                "calendar",
                "caution",
                "sorting",
            ];
            if siblings.contains(&root) {
                continue;
            }
            assert!(allowed.contains(&root), "{module} imports {root}: {line}");
        }
    }
}

#[test]
fn the_quarantine_has_no_sender_submission_or_policy_write_port() {
    let mut code = String::new();
    for module in &NEW_MODULES[..5] {
        code.push_str(&code_of(
            &fs::read_to_string(domain_dir().join(module)).expect("module exists"),
        ));
    }
    for needle in [
        "&mut QuarantinePolicy",
        "fn send",
        "fn submit",
        "fn forward",
        "fn authorize",
        "SubmissionPort",
        "SentFolder",
        "Mutex",
        "RefCell",
        "static mut",
    ] {
        assert!(!code.contains(needle), "quarantine names {needle}");
    }
}

#[test]
fn the_calendar_source_has_one_read_only_method() {
    let code =
        code_of(&fs::read_to_string(domain_dir().join("availability.rs")).expect("module exists"));
    let start = code.find("pub trait CalendarSource").expect("the port");
    let body = &code[start..];
    let end = body.find("\n}").expect("trait end");
    let body = &body[..end];
    assert_eq!(body.matches("fn ").count(), 1, "{body}");
    assert!(body.contains("fn fetch(&self)"), "{body}");
    assert!(!body.contains("&mut self"));
}

#[test]
fn the_draft_scrubber_returns_codes_and_holds_no_text_in_them() {
    let code = code_of(
        &fs::read_to_string(domain_dir().join("outreach_scrub.rs")).expect("module exists"),
    );
    let start = code.find("pub enum ScrubCode").expect("the codes");
    let body = &code[start..];
    let end = body.find("\n}").expect("enum end");
    let body = &body[..end];
    assert!(!body.contains('('), "a code carries no payload: {body}");
    assert!(!body.contains("String"), "{body}");
}
