//! Host health (work #247), the file adapter: every golden vector that needs a file-system setup is
//! built in a scratch directory and read through the public `FileEnvelopeReader::read`. Two vectors
//! (`io_unconfigured`, `io_reader_busy`) run through the Desk in `envelope_http.rs`; two more
//! (`io_history_swapped_after_lstat`, `io_history_grows_while_read`) need the reader's internal seam
//! and run in the library's own test build (`tests/envelope_seam`).

mod envelope_support;

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use endora_desk::envelopes::{self as env, Input, Report};
use endora_desk::ports::EnvelopeReader as _;
use endora_desk::reader_envelope::FileEnvelopeReader;
use envelope_support as sup;
use serde_json::Value;

fn mismatch(v: &Value, r: &Report) -> Vec<String> {
    let mut why = Vec::new();
    let text = endora_desk::api::envelopes(r).to_string();
    if !sup::same_json(&text, &v["expect"]["api"]) {
        why.push(format!("api: got {text}"));
    }
    let h = &v["expect"]["html"];
    if h["banner_class"] != env::banner_class(r.status)
        || h["banner_text"] != env::banner_text(r.status).as_str()
        || h["freshness_text"] != env::freshness_text(r.freshness)
        || h["chip_text"] != env::chip_text(r).map_or(Value::Null, Value::from)
    {
        why.push("html sentences differ".to_owned());
    }
    why
}

/// What a directory holds: name, size, mode and modification time, for "nothing changed" checks.
fn listing(dir: &Path) -> BTreeMap<String, (u64, u32, i64, i64)> {
    let mut out = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        if let Ok(m) = std::fs::symlink_metadata(e.path()) {
            out.insert(
                e.file_name().to_string_lossy().into_owned(),
                (m.len(), m.mode(), m.mtime(), m.mtime_nsec()),
            );
        }
    }
    out
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn pad_to(mut bytes: Vec<u8>, spec: &Value) -> Vec<u8> {
    let n = usize::try_from(spec["bytes"].as_u64().expect("bytes")).unwrap();
    let pad = sup::hex(spec["pad_byte_hex"].as_str().expect("pad byte"))[0];
    assert!(
        bytes.len() <= n,
        "the content is already longer than the pad target"
    );
    bytes.resize(n, pad);
    assert_eq!(bytes.len(), n);
    bytes
}

/// Builds the vector's `fs` situation. Returns the configured directory, or `None` when the case
/// was skipped (a permission case under root), with the reason printed.
fn build(v: &Value) -> Option<PathBuf> {
    let fs = sup::fs(v).expect("an fs vector");
    let base = sup::scratch(sup::id(v));
    let dir = base.join("export");
    let needs_perm = fs["dir"] == "mode_000"
        || fs["dir"] == "read_only"
        || [&fs["envelope.jsonl"], &fs["envelope-meta.json"]]
            .iter()
            .any(|f| f["kind"] == "mode_000");
    if needs_perm && sup::running_as_root() {
        println!(
            "SKIP {}: permission case cannot be shown as root",
            sup::id(v)
        );
        return None;
    }
    for key in fs.as_object().unwrap().keys() {
        assert!(
            [
                "dir",
                "envelope.jsonl",
                "envelope-meta.json",
                "extra_files",
                "assert_opened_only",
                "assert_listing_unchanged"
            ]
            .contains(&key.as_str()),
            "{}: unknown fs key {key}",
            sup::id(v)
        );
    }
    match fs["dir"].as_str() {
        Some("missing") => return Some(dir),
        Some("regular_file") => {
            std::fs::write(&dir, b"not a directory\n").unwrap();
            return Some(dir);
        }
        Some("symlink_to_dir") => {
            let real = base.join("real");
            std::fs::create_dir(&real).unwrap();
            sup::write_files(&real, v);
            symlink(&real, &dir).unwrap();
            return Some(dir);
        }
        Some("mode_000" | "read_only") | None => {}
        Some(other) => panic!("{}: unknown dir kind {other}", sup::id(v)),
    }
    std::fs::create_dir(&dir).unwrap();
    let contents = [
        ("envelope.jsonl", Some(sup::history_bytes(v))),
        ("envelope-meta.json", sup::meta_bytes(v)),
    ];
    for (name, content) in contents {
        let p = dir.join(name);
        let spec = &fs[name];
        match spec["kind"].as_str() {
            None => {
                if let Some(c) = content {
                    std::fs::write(&p, c).unwrap();
                }
            }
            Some("absent") => {}
            Some("symlink_to_file") => {
                let elsewhere = base.join(format!("elsewhere-{name}"));
                std::fs::write(&elsewhere, content.unwrap_or_default()).unwrap();
                symlink(&elsewhere, &p).unwrap();
            }
            Some("dangling_symlink") => symlink(base.join("nothing-here"), &p).unwrap(),
            Some("directory") => std::fs::create_dir(&p).unwrap(),
            Some("fifo") => assert!(sup::mkfifo(&p), "mkfifo is needed for the FIFO case"),
            Some("pad_to") => {
                std::fs::write(&p, pad_to(content.unwrap_or_default(), spec)).unwrap()
            }
            Some("mode_000") => {
                std::fs::write(&p, content.unwrap_or_default()).unwrap();
                chmod(&p, 0o000);
            }
            Some(other) => panic!("{}: unknown file kind {other}", sup::id(v)),
        }
    }
    if let Some(extra) = fs["extra_files"].as_object() {
        for (name, text) in extra {
            std::fs::write(dir.join(name), text.as_str().unwrap()).unwrap();
        }
    }
    match fs["dir"].as_str() {
        Some("mode_000") => chmod(&dir, 0o000),
        Some("read_only") => {
            for name in ["envelope.jsonl", "envelope-meta.json"] {
                chmod(&dir.join(name), 0o444);
            }
            chmod(&dir, 0o555);
        }
        _ => {}
    }
    Some(dir)
}

const ELSEWHERE: [&str; 4] = [
    "io_unconfigured",
    "io_reader_busy",
    "io_history_swapped_after_lstat",
    "io_history_grows_while_read",
];

#[test]
fn every_file_system_vector_read_through_the_public_reader_matches() {
    let mut failed = Vec::new();
    let (mut passed, mut skipped) = (0, 0);
    for v in sup::vectors().iter().filter(|v| sup::fs(v).is_some()) {
        if ELSEWHERE.contains(&sup::id(v)) {
            continue;
        }
        let Some(dir) = build(v) else {
            skipped += 1;
            continue;
        };
        let before = listing(&dir);
        let input = FileEnvelopeReader::new(&dir).read();
        let r = env::evaluate(&input, sup::now_s(v));
        assert_eq!(
            before,
            listing(&dir),
            "{}: the directory changed",
            sup::id(v)
        );
        let why = mismatch(v, &r);
        if why.is_empty() {
            passed += 1;
        } else {
            failed.push(format!("{}: {input:?}: {}", sup::id(v), why.join(" | ")));
        }
        let _ = sup::make_writable(dir.parent().unwrap());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
    println!(
        "file-system vectors via the public reader: {passed} passed, {skipped} skipped (root), {} failed",
        failed.len()
    );
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert_eq!(passed + skipped, 19);
}

#[test]
fn the_read_only_directory_is_listed_the_same_before_and_after() {
    let v = sup::vector("io_read_only_directory_works");
    assert_eq!(sup::fs(v).unwrap()["assert_listing_unchanged"], true);
    let Some(dir) = build(v) else { return };
    let before = listing(&dir);
    assert_eq!(before.len(), 2);
    for _ in 0..3 {
        let r = env::evaluate(&FileEnvelopeReader::new(&dir).read(), sup::now_s(v));
        assert_eq!(r.status, env::Status::Ok);
    }
    assert_eq!(before, listing(&dir));
    let _ = sup::make_writable(dir.parent().unwrap());
}

/// Every name but the two is a FIFO: opening any of them would block this read forever. The read
/// finishes, so none was opened; the failing class cache vector proves the same with real content.
#[test]
fn only_the_two_named_files_are_ever_opened() {
    let v = sup::vector("coverage_failing_r9_cache_never_read");
    assert_eq!(
        sup::fs(v).unwrap()["assert_opened_only"],
        serde_json::json!(["envelope-meta.json", "envelope.jsonl"])
    );
    let base = sup::scratch("opened-only");
    let dir = base.join("export");
    std::fs::create_dir(&dir).unwrap();
    sup::write_files(&dir, v);
    let decoys = [
        "class-cache.json",
        "envelope-report.md",
        "envelope-corrupt.log",
        ".lock",
        "envelope.jsonl.tmp",
        "envelope-meta.json.tmp",
    ];
    for d in decoys {
        assert!(sup::mkfifo(&dir.join(d)), "mkfifo is needed for this test");
    }
    let before = listing(&dir);
    let (tx, rx) = mpsc::channel();
    let d2 = dir.clone();
    std::thread::spawn(move || {
        let _ = tx.send(FileEnvelopeReader::new(&d2).read());
    });
    let input = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the read finished, so no decoy FIFO was opened");
    let r = env::evaluate(&input, sup::now_s(v));
    assert!(mismatch(v, &r).is_empty(), "{:?}", mismatch(v, &r));
    assert_eq!(r.status, env::Status::Ok);
    assert_eq!(before, listing(&dir), "nothing created, renamed or removed");
}

#[test]
fn a_missing_meta_file_is_no_stamps_not_an_error_and_history_comes_first() {
    let base = sup::scratch("meta-missing");
    let v = sup::vector("meta_missing_is_info_only");
    sup::write_files(&base, v);
    let input = FileEnvelopeReader::new(&base).read();
    let Input::Files { history, meta } = &input else {
        panic!("{input:?}")
    };
    assert!(history.is_ok());
    assert_eq!(meta, &Ok(None));
    let r = env::evaluate(&input, sup::now_s(v));
    assert!(mismatch(v, &r).is_empty());
}

#[test]
fn a_file_over_its_cap_is_never_partially_read() {
    let base = sup::scratch("caps");
    let v = sup::vector("sum_all_ok_full_history");
    sup::write_files(&base, v);
    let big = pad_to(
        sup::history_bytes(v),
        &serde_json::json!({"bytes": env::HISTORY_CAP + 1, "pad_byte_hex": "0a"}),
    );
    std::fs::write(base.join("envelope.jsonl"), big).unwrap();
    let input = FileEnvelopeReader::new(&base).read();
    let Input::Files { history, .. } = input else {
        panic!()
    };
    assert_eq!(history, Err(env::FileFault::TooLarge));
}

#[test]
fn a_directory_without_search_permission_is_unreadable_not_missing() {
    if sup::running_as_root() {
        println!("SKIP: permission case cannot be shown as root");
        return;
    }
    let base = sup::scratch("no-search");
    let dir = base.join("export");
    std::fs::create_dir(&dir).unwrap();
    sup::write_files(&dir, sup::vector("sum_all_ok_full_history"));
    chmod(&dir, 0o644);
    let input = FileEnvelopeReader::new(&dir).read();
    chmod(&dir, 0o755);
    assert_eq!(input, Input::DirFault(env::DirFault::Unreadable));
}
