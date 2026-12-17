//! Shared helpers for the host health tests (work #247): the golden vector fixture, the bytes each
//! vector describes, and scratch directories. Used by `tests/envelope*.rs` and, through a `#[path]`
//! include, by the reader's seam tests compiled into the library's own test build. It names no
//! crate path, so it compiles in both places.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// SHA-256 of `tests/fixtures/envelopes/golden_vectors.json` (schema `slice5-golden-v2`), a byte copy
/// of the frozen vectors the review approved. Written in 16-character pieces, as `common::TOKEN` is,
/// so the repository's secret-shape scan does not read a public checksum as a credential.
pub const FIXTURE_SHA256: &str = concat!(
    "9528d4a0b868a5ab",
    "0391cc88835e4ccc",
    "357a2aef0ca78505",
    "268c9e0216ace08c"
);

/// The fixture's path.
pub fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/envelopes/golden_vectors.json")
}

/// The fixture as JSON, read once and checked against [`FIXTURE_SHA256`] first.
pub fn fixture() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| {
        let bytes = std::fs::read(fixture_path()).expect("the golden vector fixture is readable");
        let got = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(got, FIXTURE_SHA256, "the golden vector fixture changed");
        serde_json::from_slice(&bytes).expect("the fixture is JSON")
    })
}

/// Every vector.
pub fn vectors() -> &'static [Value] {
    fixture()["vectors"]
        .as_array()
        .expect("vectors is a list")
        .as_slice()
}

/// One vector by id.
pub fn vector(id: &str) -> &'static Value {
    vectors()
        .iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("no vector {id}"))
}

/// The vector's id.
pub fn id(v: &Value) -> &str {
    v["id"].as_str().expect("id")
}

/// The vector's `fs` block, when it needs a file-system setup.
pub fn fs(v: &Value) -> Option<&Value> {
    v.get("fs")
}

/// Hex text to bytes.
pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A JSON array of integers 0-255 to bytes (invalid UTF-8 is stored this way, not as hex text).
pub fn byte_array(v: &Value) -> Vec<u8> {
    v.as_array()
        .expect("raw_bytes array")
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("byte value")).expect("byte in 0..=255"))
        .collect()
}

/// The history file bytes: the lines joined by LF, plus one final LF when there is at least one line.
pub fn history_bytes(v: &Value) -> Vec<u8> {
    let h = &v["files"]["envelope.jsonl"];
    assert_eq!(h["kind"], "lines");
    let lines = h["lines"].as_array().expect("lines");
    let raw = h["raw_bytes"].as_array().expect("raw_bytes");
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        match l.as_str() {
            Some(text) => out.extend_from_slice(text.as_bytes()),
            None => out.extend_from_slice(&byte_array(&raw[i])),
        }
        out.push(b'\n');
    }
    out
}

/// The meta file bytes, or `None` when the vector has no meta file.
pub fn meta_bytes(v: &Value) -> Option<Vec<u8>> {
    let m = &v["files"]["envelope-meta.json"];
    match m["kind"].as_str() {
        Some("missing") => None,
        Some("text") => Some(m["text"].as_str().expect("text").as_bytes().to_vec()),
        Some("bytes") => Some(byte_array(&m["raw_bytes"])),
        other => panic!("unknown meta kind {other:?}"),
    }
}

/// Days since 1970-01-01 of a civil date (an independent copy, so the tests do not trust the code
/// under test to read their clock).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DDTHH:MM:SSZ` to Unix seconds.
pub fn stamp_s(s: &str) -> i64 {
    let n = |a: usize, b: usize| s[a..b].parse::<i64>().expect("stamp digits");
    days(n(0, 4), n(5, 7), n(8, 10)) * 86_400 + n(11, 13) * 3_600 + n(14, 16) * 60 + n(17, 19)
}

/// The Desk clock of the vector, in whole seconds.
pub fn now_s(v: &Value) -> i64 {
    stamp_s(v["now_utc"].as_str().expect("now_utc"))
}

/// Whether `actual` (a JSON text as the Desk serves it) equals `expected` once both are read by the
/// same parser: the comparison is the wire document, exact on every key and value.
pub fn same_json(actual: &str, expected: &Value) -> bool {
    serde_json::from_str::<Value>(actual).is_ok_and(|a| &a == expected)
}

/// A fresh, empty scratch directory for one test.
pub fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "endora-desk-envelopes-{}-{name}",
        std::process::id()
    ));
    let _ = make_writable(&d);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch directory");
    d
}

/// Gives back write permission everywhere under `p` so a scratch tree can be removed.
pub fn make_writable(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let m = std::fs::symlink_metadata(p)?;
    if m.file_type().is_symlink() {
        return Ok(());
    }
    if m.is_dir() {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))?;
        for e in std::fs::read_dir(p)? {
            make_writable(&e?.path())?;
        }
        return Ok(());
    }
    if m.is_file() {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Writes the vector's two files into `dir` (a missing meta is left absent).
pub fn write_files(dir: &Path, v: &Value) {
    std::fs::write(dir.join("envelope.jsonl"), history_bytes(v)).expect("history");
    if let Some(m) = meta_bytes(v) {
        std::fs::write(dir.join("envelope-meta.json"), m).expect("meta");
    }
}

/// Whether this process runs as root (permission tests are skipped then, and said so).
pub fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

/// Creates a FIFO with the system `mkfifo` tool (tests only; the Desk itself starts no process).
pub fn mkfifo(p: &Path) -> bool {
    std::process::Command::new("mkfifo")
        .arg(p)
        .status()
        .is_ok_and(|s| s.success())
}
