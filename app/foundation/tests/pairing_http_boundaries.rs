//! Boundaries of Slice 8c (ADR 0159, section 8.1) in the composition root: `rustls::` is used in
//! `app/foundation/src/pairing_http.rs` only and named by no file under `domains/`; a listening
//! socket appears only there; the one older socket user (`diagnosis.rs`, the loopback model call)
//! keeps its client stream and nothing else; the crypto provider is named explicitly; and the
//! `endora-foundation` manifest has no TLS, HTTP or async crate. Each scan has a teeth test.

use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Whether `token` starts a word somewhere in `line`.
fn has_word(line: &str, token: &str) -> bool {
    line.match_indices(token).any(|(at, _)| {
        line[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The tokens found in `text` as words, outside `//` comment lines.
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
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// The files under `dir` that hold any of `tokens`, relative to the workspace.
fn users(dir: &Path, tokens: &[&str]) -> Vec<String> {
    let mut files = Vec::new();
    rust_files(dir, &mut files);
    let mut found: Vec<String> = files
        .iter()
        .filter(|p| !hits(&std::fs::read_to_string(p).unwrap(), tokens).is_empty())
        .map(|p| {
            p.strip_prefix(workspace())
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    found.sort();
    found
}

#[test]
fn rustls_is_used_in_the_pairing_adapter_only() {
    let root = workspace();
    assert_eq!(
        users(&root.join("app/foundation/src"), &["rustls"]),
        ["app/foundation/src/pairing_http.rs"]
    );
    let in_domains: Vec<String> = users(&root.join("domains"), &["rustls"])
        .into_iter()
        .filter(|p| p.contains("/src/"))
        .collect();
    assert!(
        in_domains.is_empty(),
        "no source under domains/ names rustls"
    );
}

#[test]
fn a_listening_socket_lives_in_the_pairing_adapter_only() {
    let src = workspace().join("app/foundation/src");
    // `delivery_http.rs` (Slice 7b.3) names `TcpListener` only inside its `#[cfg(test)]` module: the
    // ephemeral loopback receivers its unit tests send to. No production listener lives there.
    assert_eq!(
        users(&src, &["TcpListener"]),
        [
            "app/foundation/src/delivery_http.rs",
            "app/foundation/src/models.rs",
            "app/foundation/src/pairing_http.rs"
        ]
    );
    // `models.rs` (Slice 9a) does the same: its fake model servers are test-only listeners.
    let models = std::fs::read_to_string(src.join("models.rs")).unwrap();
    let models_tests = models
        .find("#[cfg(test)]")
        .expect("models.rs keeps its loopback fake servers in a cfg(test) module");
    assert!(
        hits(&models[..models_tests], &["TcpListener"]).is_empty(),
        "models.rs names TcpListener outside its cfg(test) module"
    );
    let delivery = std::fs::read_to_string(src.join("delivery_http.rs")).unwrap();
    let test_module = delivery
        .find("#[cfg(test)]")
        .expect("delivery_http.rs keeps its loopback receivers in a cfg(test) module");
    assert!(
        hits(&delivery[..test_module], &["TcpListener"]).is_empty(),
        "delivery_http.rs names TcpListener outside its cfg(test) module"
    );
    // The loopback model clients keep their streams (`diagnosis.rs`, and `models.rs` of Slice 9a,
    // 127.0.0.1 only, pinned by `setup_boundaries.rs`); no other file gains one.
    assert_eq!(
        users(&src, &["TcpStream", "ToSocketAddrs"]),
        [
            "app/foundation/src/diagnosis.rs",
            "app/foundation/src/models.rs",
            "app/foundation/src/pairing_http.rs"
        ]
    );
}

#[test]
fn the_adapter_names_the_ring_provider_and_tls13_only() {
    let text =
        std::fs::read_to_string(workspace().join("app/foundation/src/pairing_http.rs")).unwrap();
    assert!(text.contains("rustls::crypto::ring::default_provider()"));
    assert!(text.contains("builder_with_provider"));
    assert!(text.contains("with_protocol_versions(&[&rustls::version::TLS13])"));
    assert!(!text.contains("rustls::version::TLS12"));
    assert!(!text.contains("webpki_roots") && !text.contains("rcgen"));
    // The only `ring::` spelling here is the provider's.
    for line in text.lines().filter(|l| has_word(l, "ring::")) {
        assert!(line.contains("rustls::crypto::ring::"), "{line}");
    }
}

#[test]
fn the_foundation_crate_has_no_tls_http_or_async_dependency() {
    let manifest =
        std::fs::read_to_string(workspace().join("domains/foundation/Cargo.toml")).unwrap();
    let deps: Vec<&str> = manifest
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
        .collect();
    for banned in ["rustls", "ureq", "hyper", "tokio", "reqwest"] {
        assert!(!deps.contains(&banned), "{banned}");
    }
    let cli = std::fs::read_to_string(workspace().join("app/foundation/Cargo.toml")).unwrap();
    assert!(
        cli.contains(
            "rustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"std\"] }"
        ),
        "the one reviewed edge"
    );
}

#[test]
fn the_scans_have_teeth() {
    assert_eq!(hits("use rustls::ServerConfig;", &["rustls"]), ["rustls"]);
    assert_eq!(
        hits("let l = std::net::TcpListener::bind(a);", &["TcpListener"]),
        ["TcpListener"]
    );
    assert!(hits("// TcpListener in a comment", &["TcpListener"]).is_empty());
    assert!(hits("let rustlsish = 1;", &["rustls"]).len() == 1);
    assert!(hits("let my_rustls = 1;", &["rustls"]).is_empty());
}
