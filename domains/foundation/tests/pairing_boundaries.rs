//! Boundaries of Slice 8b (ADR 0159): zero network in the three new pairing files (no socket, no
//! name resolution, no process, no HTTP or async crate), and `ring` used in
//! `infrastructure/pairing_crypto.rs` only (never in `domain/`, never elsewhere in the crate).
//! Each scan has its own teeth test (the 8a purity pattern).

use std::path::{Path, PathBuf};

const NETWORK_TOKENS: [&str; 8] = [
    "TcpListener",
    "TcpStream",
    "UdpSocket",
    "ToSocketAddrs",
    "std::process",
    "reqwest",
    "ureq",
    "tokio",
];

const PAIRING_FILES: [&str; 3] = [
    "src/application/pairing.rs",
    "src/infrastructure/pairing_crypto.rs",
    "src/infrastructure/pairing_wire.rs",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Whether `token` starts a word somewhere in `line` (so `ring::` is not found in `String::`).
fn has_word(line: &str, token: &str) -> bool {
    line.match_indices(token).any(|(at, _)| {
        line[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The tokens of `tokens` found in `text` as words, outside `//` comment lines.
fn hits(text: &str, tokens: &[&str]) -> Vec<String> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| {
            tokens
                .iter()
                .filter(move |t| has_word(l, t))
                .map(|t| (*t).to_owned())
        })
        .collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn the_three_pairing_files_open_no_network_and_spawn_nothing() {
    for f in PAIRING_FILES {
        let text = std::fs::read_to_string(root().join(f)).unwrap();
        assert!(text.len() > 1000, "{f} is real code");
        assert_eq!(hits(&text, &NETWORK_TOKENS), Vec::<String>::new(), "{f}");
    }
}

#[test]
fn the_network_scan_has_teeth() {
    let planted = "fn f() {\n    let s = std::net::TcpStream::connect(\"x\");\n}\n";
    assert_eq!(hits(planted, &NETWORK_TOKENS), ["TcpStream"]);
    assert_eq!(hits("use tokio::spawn;", &NETWORK_TOKENS), ["tokio"]);
    assert!(hits("// TcpListener in a comment only", &NETWORK_TOKENS).is_empty());
}

#[test]
fn ring_is_used_only_in_the_crypto_adapter() {
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    let users: Vec<String> = files
        .iter()
        .filter(|p| !hits(&std::fs::read_to_string(p).unwrap(), &["ring::"]).is_empty())
        .map(|p| {
            p.strip_prefix(root())
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(users, ["src/infrastructure/pairing_crypto.rs"]);
}

#[test]
fn the_ring_scan_has_teeth() {
    assert_eq!(hits("use ring::hmac;", &["ring::"]), ["ring::"]);
    assert!(hits("let string = 1;", &["ring::"]).is_empty());
    assert!(hits("let s = String::new();", &["ring::"]).is_empty());
    assert_eq!(
        hits("let k = (ring::hmac::HMAC_SHA256);", &["ring::"]),
        ["ring::"]
    );
}

#[test]
fn the_domain_stays_free_of_ring_and_of_the_new_adapters() {
    let mut files = Vec::new();
    rust_files(&root().join("src/domain"), &mut files);
    for p in files {
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            hits(
                &text,
                &["ring::", "pairing_crypto", "pairing_wire", "infrastructure"]
            )
            .is_empty(),
            "{}",
            p.display()
        );
    }
}

/// Slice 8c (section 8.1): the transport port, the loop and the notice store speak bytes,
/// endpoints and keys only.
const TRANSPORT_FILES: [&str; 2] = [
    "src/application/pairing_transport.rs",
    "src/infrastructure/pairing_notices.rs",
];

const TRANSPORT_TOKENS: [&str; 12] = [
    "TcpListener",
    "TcpStream",
    "UdpSocket",
    "ToSocketAddrs",
    "std::net",
    "std::process",
    "std::thread",
    "rustls",
    "ureq",
    "reqwest",
    "tokio",
    "hyper",
];

#[test]
fn the_transport_port_and_the_notice_store_open_no_network_and_spawn_nothing() {
    for f in TRANSPORT_FILES {
        let text = std::fs::read_to_string(root().join(f)).unwrap();
        assert!(text.len() > 1000, "{f} is real code");
        assert_eq!(hits(&text, &TRANSPORT_TOKENS), Vec::<String>::new(), "{f}");
        assert!(hits(&text, &["ring::"]).is_empty(), "{f}: no crypto crate");
    }
    // The 8b service file now also stays clear of std::net, threads and TLS.
    let service = std::fs::read_to_string(root().join("src/application/pairing.rs")).unwrap();
    assert_eq!(hits(&service, &TRANSPORT_TOKENS), Vec::<String>::new());
}

#[test]
fn the_transport_scan_has_teeth() {
    assert_eq!(
        hits("use std::net::SocketAddr;", &TRANSPORT_TOKENS),
        ["std::net"]
    );
    assert_eq!(
        hits("let h = std::thread::spawn(f);", &TRANSPORT_TOKENS),
        ["std::thread"]
    );
    assert_eq!(hits("use rustls::Stream;", &TRANSPORT_TOKENS), ["rustls"]);
    assert!(hits("/// rustls in a doc comment", &TRANSPORT_TOKENS).is_empty());
}

#[test]
fn no_source_file_of_the_crate_names_rustls() {
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    for p in files {
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(hits(&text, &["rustls"]).is_empty(), "{}", p.display());
    }
}

/// Slice 8d (work #299 sections 2.3 and 8): the frame codec reaches no database, socket or TLS
/// crate; `GrantEvent` is a struct of its own, never a `LocalEvent` variant, so `LocalEvent`
/// keeps `Copy`; `apply_local_grant` takes no transport, store or clock type.
#[test]
fn the_peer_log_codec_reaches_no_database_socket_or_tls() {
    let text = std::fs::read_to_string(root().join("src/application/peer_log.rs")).unwrap();
    assert!(text.len() > 1000, "peer_log.rs is real code");
    assert_eq!(hits(&text, &TRANSPORT_TOKENS), Vec::<String>::new());
    assert!(hits(&text, &["rusqlite", "ring::"]).is_empty());
    assert_eq!(
        hits("use rusqlite::Connection;", &["rusqlite"]),
        ["rusqlite"]
    );
}

#[test]
fn local_event_stays_copy_and_grant_event_is_its_own_struct() {
    let text = std::fs::read_to_string(root().join("src/domain/pairing/mod.rs")).unwrap();
    let local = text
        .find("pub enum LocalEvent {")
        .expect("LocalEvent is declared");
    let derive_line = text[..local].lines().next_back().unwrap_or_default();
    assert!(derive_line.contains("Copy"), "{derive_line}");
    let body = &text[local..local + text[local..].find("\n}\n").unwrap()];
    assert!(
        !body.contains("Grant"),
        "GrantEvent is not a LocalEvent variant"
    );
    assert!(text.contains("pub struct GrantEvent {"));
    let machine = std::fs::read_to_string(root().join("src/domain/pairing/machine.rs")).unwrap();
    let at = machine
        .find("pub fn apply_local_grant(")
        .expect("apply_local_grant is declared");
    let signature = &machine[at..at + machine[at..].find('{').unwrap()];
    for word in ["Transport", "Store", "Clock", "Connection", "Core"] {
        assert!(!signature.contains(word), "{word} in {signature}");
    }
    // The amended rule keeps the wire's `match *event` on the Copy enum.
    assert!(machine.contains("match *event"));
}
