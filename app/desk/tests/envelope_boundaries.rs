//! Host health (work #247): the promises of the two new modules, as tests that fail the build. The
//! evaluator is pure (bytes and a clock reading in, a report out); the adapter only looks and reads,
//! names no file but the two, never lists a directory and never waits for the gate.

use std::path::PathBuf;

fn src(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(name),
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Source without its comment lines.
fn code(name: &str) -> String {
    src(name)
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_evaluator_touches_no_file_socket_environment_process_or_clock() {
    let text = code("envelopes.rs");
    for banned in [
        "std::fs",
        "std::io",
        "std::net",
        "std::env",
        "std::process",
        "File::",
        "TcpStream",
        "SystemTime",
        "Instant",
        "std::thread",
        "unsafe",
    ] {
        assert!(!text.contains(banned), "envelopes.rs contains `{banned}`");
    }
}

#[test]
fn the_adapter_only_looks_and_reads() {
    let text = code("reader_envelope.rs");
    for banned in [
        "fs::write",
        "File::create",
        "remove_file",
        "remove_dir",
        "fs::rename",
        "create_dir",
        "set_permissions",
        "fs::copy",
        "OpenOptions",
        "read_dir",
        "Command",
        "unsafe",
        "libc",
        "hard_link",
        "fs::symlink(",
        "set_len",
        "write_all",
        "std::net",
        "std::env",
        "std::thread",
    ] {
        assert!(
            !text.contains(banned),
            "reader_envelope.rs contains `{banned}`"
        );
    }
    // It names no file but the two constants (which live in the evaluator).
    for name in [
        ".json",
        ".jsonl",
        "class-cache",
        "report",
        "corrupt",
        ".lock",
        ".tmp",
    ] {
        assert!(
            !text.contains(name),
            "reader_envelope.rs names a file: `{name}`"
        );
    }
    assert!(text.contains("HISTORY_FILE") && text.contains("META_FILE"));
    assert!(
        text.contains("symlink_metadata"),
        "it looks before it opens"
    );
}

#[test]
fn the_two_file_names_are_the_only_ones_and_are_defined_once() {
    let text = code("envelopes.rs");
    assert_eq!(
        text.matches("\"envelope.jsonl\"").count(),
        1,
        "HISTORY_FILE is defined once"
    );
    assert_eq!(text.matches("\"envelope-meta.json\"").count(), 1);
    for other in [
        "class-cache.json",
        "envelope-report.md",
        "envelope-corrupt.log",
    ] {
        assert!(!text.contains(other), "envelopes.rs names `{other}`");
    }
}

#[test]
fn the_gate_is_only_ever_tried_never_waited_on() {
    let desk = code("desk.rs");
    assert!(desk.contains("envelope_gate.try_lock()"));
    assert!(
        !desk.contains("envelope_gate.lock()"),
        "a blocking lock would queue requests behind a stuck read"
    );
}

#[test]
fn the_mutation_seam_is_used_by_no_production_module() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if name == "envelopes.rs" || p.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        let text = code(&name);
        assert!(
            !text.contains("evaluate_mutant") && !text.contains("Mutant::"),
            "{name} reaches the mutation seam"
        );
    }
}

#[test]
fn the_routes_are_answered_before_cores_snapshot_is_read() {
    let http = code("http.rs");
    let envelopes = http.find("[\"envelopes\"]").expect("the page route");
    let api = http
        .find("[\"api\", \"v1\", \"envelopes\"]")
        .expect("the api route");
    let view = http.find("match desk.view()").expect("the snapshot read");
    let about = http.find("\"/about\"").expect("the about route");
    assert!(about < envelopes && envelopes < view && api < view);
}

#[test]
fn the_desk_still_names_no_docker_token_and_its_dependencies_are_unchanged() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        let text = code(&name);
        assert!(
            !text.to_ascii_lowercase().contains(&["doc", "ker"].concat()),
            "{name}"
        );
    }
    let toml =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .unwrap();
    let deps: Vec<&str> = toml
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap()
        .lines()
        .filter_map(|l| l.split('=').next())
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.starts_with('#'))
        .collect();
    assert_eq!(
        deps,
        [
            "endora-foundation",
            "endora-kernel",
            "serde_json",
            "rusqlite",
            "sha2"
        ]
    );
}

#[test]
fn the_new_files_hold_no_em_dash_en_dash_or_other_non_ascii_text() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "src/envelopes.rs",
        "src/reader_envelope.rs",
        "tests/envelopes.rs",
        "tests/envelope_reader.rs",
        "tests/envelope_http.rs",
        "tests/envelope_boundaries.rs",
        "tests/envelope_support/mod.rs",
        "tests/envelope_seam/mod.rs",
        "tests/fixtures/envelopes/golden_vectors.json",
    ] {
        let bytes = std::fs::read(root.join(rel)).unwrap();
        assert!(bytes.is_ascii(), "{rel} holds a non-ASCII byte");
    }
}
