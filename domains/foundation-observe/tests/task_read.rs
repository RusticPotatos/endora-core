//! `task.receipt`'s descriptor-confined read and its config checks (work #235, Slice 3): links are
//! refused at every step, a pipe or a directory in the file's place returns at once and is refused,
//! size, type and time are judged on the opened descriptor, a receipt must name the profile it sits
//! under, and an old receipt is history, not a fault. No network, no model; times are set with
//! `File::set_modified`, and the clock is a fixed one.

#![cfg(unix)]

use std::fs::{File, OpenOptions};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use endora_foundation::application::Capability;
use endora_foundation_observe::task::{CALL, TaskReceipt, epoch};

const LABEL: &str = "sandbox-roster";
const VERIFIER: &str = "py-unittest";

fn fixture(name: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/task");
    std::fs::read(dir.join(name)).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("task-read-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn at(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap())
}

/// The finish time of the verified golden, in epoch seconds.
fn finished() -> i64 {
    epoch("2026-12-14T15:31:10Z").unwrap()
}

fn set_mtime(path: &Path, secs: i64) {
    let f = OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(at(secs)).unwrap();
}

struct Rig {
    dir: PathBuf,
    now: i64,
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir = scratch(name);
        std::fs::create_dir_all(dir.join(LABEL).join(VERIFIER)).unwrap();
        let rig = Self {
            dir,
            now: finished() + 60,
        };
        rig.write(&fixture("valid-verified.json"));
        rig
    }
    fn latest(&self) -> PathBuf {
        self.dir.join(LABEL).join(VERIFIER).join("latest.json")
    }
    fn write(&self, body: &[u8]) {
        std::fs::write(self.latest(), body).unwrap();
        set_mtime(&self.latest(), finished() + 5);
    }
    fn cap(&self) -> TaskReceipt {
        self.cap_with(None)
    }
    fn cap_with(&self, max_age: Option<u64>) -> TaskReceipt {
        let now = self.now;
        TaskReceipt::new(&self.dir, &[(LABEL.into(), VERIFIER.into())], max_age)
            .unwrap()
            .with_clock(Arc::new(move || at(now)))
    }
    fn call(&self, cap: &TaskReceipt) -> Result<String, String> {
        cap.call(CALL, &format!("{LABEL}\n{VERIFIER}"))
            .map(|o| o.result)
            .map_err(|f| f.reason)
    }
}

#[test]
fn a_plain_receipt_under_plain_directories_reads_and_the_row_is_the_block() {
    let rig = Rig::new("plain");
    let out = rig
        .cap()
        .call(CALL, &format!("{LABEL}\n{VERIFIER}"))
        .unwrap();
    assert!(
        out.result
            .starts_with("sandbox-roster/py-unittest task t-20261214T153000Z-a1b2c3: verified\n")
    );
    assert_eq!(out.cost_micros, 0);
    assert_eq!(
        out.evidence,
        format!(
            "read {} bytes of sandbox-roster/py-unittest/latest.json",
            fixture("valid-verified.json").len()
        )
    );
    assert_eq!(out.facts.len(), 2);
}

#[test]
fn a_missing_receipt_says_there_is_none_yet() {
    let rig = Rig::new("missing");
    std::fs::remove_file(rig.latest()).unwrap();
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(
        e.contains("no receipt yet for sandbox-roster/py-unittest"),
        "{e}"
    );
}

#[test]
fn a_symlinked_file_is_refused() {
    let rig = Rig::new("linkfile");
    let real = rig.latest().with_file_name("real.json");
    std::fs::rename(rig.latest(), &real).unwrap();
    symlink("real.json", rig.latest()).unwrap();
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(e.contains("not a plain file") || e.contains("link"), "{e}");
}

#[test]
fn a_symlinked_directory_out_of_the_tree_is_refused_and_never_read() {
    let rig = Rig::new("linkdir");
    let outside = scratch("linkdir-outside");
    std::fs::create_dir_all(outside.join(VERIFIER)).unwrap();
    std::fs::write(
        outside.join(VERIFIER).join("latest.json"),
        fixture("valid-verified.json"),
    )
    .unwrap();
    set_mtime(&outside.join(VERIFIER).join("latest.json"), finished() + 5);
    std::fs::remove_dir_all(rig.dir.join(LABEL)).unwrap();
    symlink(&outside, rig.dir.join(LABEL)).unwrap();
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(e.contains("not a plain file") || e.contains("link"), "{e}");
}

#[test]
fn a_named_pipe_in_the_place_of_the_file_returns_at_once_and_is_refused() {
    let rig = Rig::new("fifo");
    std::fs::remove_file(rig.latest()).unwrap();
    let c = std::ffi::CString::new(rig.latest().to_str().unwrap()).unwrap();
    assert_eq!(unsafe_free_mkfifo(&c), 0);
    let cap = rig.cap();
    let (tx, rx) = std::sync::mpsc::channel();
    let line = format!("{LABEL}\n{VERIFIER}");
    std::thread::spawn(move || {
        let _ = tx.send(cap.call(CALL, &line).map(|_| ()).map_err(|f| f.reason));
    });
    let got = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the read must not block on a pipe");
    assert!(got.unwrap_err().contains("not a plain file"));
}

/// Makes a named pipe with the `mkfifo` utility (the workspace forbids `unsafe`, so no libc call).
fn unsafe_free_mkfifo(path: &std::ffi::CStr) -> i32 {
    let p = path.to_str().unwrap();
    i32::from(
        !std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .unwrap()
            .success(),
    )
}

#[test]
fn a_directory_in_the_place_of_the_file_is_refused() {
    let rig = Rig::new("dirslot");
    std::fs::remove_file(rig.latest()).unwrap();
    std::fs::create_dir(rig.latest()).unwrap();
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(e.contains("not a plain file"), "{e}");
}

#[test]
fn an_oversized_file_is_refused_on_its_own_size_before_a_byte_is_read() {
    let rig = Rig::new("big");
    std::fs::write(rig.latest(), vec![b' '; 64 * 1024 + 1]).unwrap();
    set_mtime(&rig.latest(), finished() + 5);
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(
        e.contains("65537 bytes"),
        "judged on the descriptor's size: {e}"
    );
    assert!(e.contains("over 64 KiB"));
}

#[test]
fn a_file_dated_far_in_the_future_is_a_clock_fault_and_slightly_ahead_is_accepted() {
    let rig = Rig::new("future");
    set_mtime(&rig.latest(), rig.now + 3600);
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(e.contains("clock fault"), "{e}");
    set_mtime(&rig.latest(), rig.now + 120);
    assert!(rig.call(&rig.cap()).is_ok(), "within the five-minute skew");
}

#[test]
fn an_old_receipt_is_history_not_a_fault_unless_an_age_bound_is_configured() {
    let mut rig = Rig::new("old");
    rig.now += 90 * 86_400;
    assert!(
        rig.call(&rig.cap()).is_ok(),
        "no bound: a receipt is a past event"
    );
    assert!(
        rig.call(&rig.cap_with(Some(31_536_000))).is_ok(),
        "inside a one-year bound"
    );
    let e = rig.call(&rig.cap_with(Some(86_400))).unwrap_err();
    assert!(e.contains("over the configured bound"), "{e}");
    rig.now = finished() + 60;
    assert!(
        rig.call(&rig.cap_with(Some(86_400))).is_ok(),
        "a fresh receipt passes the bound"
    );
}

#[test]
fn a_receipt_that_claims_to_have_finished_after_it_was_written_is_refused() {
    let rig = Rig::new("early");
    set_mtime(&rig.latest(), finished() - 3600);
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(e.contains("finished after it was written"), "{e}");
}

#[test]
fn a_receipt_copied_under_another_profile_is_refused() {
    let rig = Rig::new("mismatch");
    let other = rig.dir.join(LABEL).join("other-verifier");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("latest.json"), fixture("valid-verified.json")).unwrap();
    set_mtime(&other.join("latest.json"), finished() + 5);
    let now = rig.now;
    let cap = TaskReceipt::new(&rig.dir, &[(LABEL.into(), "other-verifier".into())], None)
        .unwrap()
        .with_clock(Arc::new(move || at(now)));
    let e = cap
        .call(CALL, &format!("{LABEL}\nother-verifier"))
        .unwrap_err()
        .reason;
    assert!(e.contains("names another profile"), "{e}");
}

#[test]
fn a_broken_receipt_on_disk_is_refused_with_its_own_reason() {
    let rig = Rig::new("broken");
    let mut body = fixture("valid-verified.json");
    let text = String::from_utf8(body.clone())
        .unwrap()
        .replace("\"edits\": 1", "\"edits\": 2");
    body = text.into_bytes();
    rig.write(&body);
    let e = rig.call(&rig.cap()).unwrap_err();
    assert!(e.contains("hash_mismatch"), "{e}");
}

#[test]
fn the_held_root_is_read_even_when_its_path_is_swapped_for_a_link() {
    let base = scratch("swap");
    let feed = base.join("feed");
    std::fs::create_dir_all(feed.join(LABEL).join(VERIFIER)).unwrap();
    let inside = feed.join(LABEL).join(VERIFIER).join("latest.json");
    std::fs::write(&inside, fixture("valid-verified.json")).unwrap();
    set_mtime(&inside, finished() + 5);
    let decoy = base.join("out").join(LABEL).join(VERIFIER);
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(decoy.join("latest.json"), fixture("valid-failed.json")).unwrap();
    set_mtime(&decoy.join("latest.json"), finished() + 5);
    let now = finished() + 60;
    let cap = TaskReceipt::new(&feed, &[(LABEL.into(), VERIFIER.into())], None)
        .unwrap()
        .with_clock(Arc::new(move || at(now)));
    std::fs::rename(&feed, base.join("moved")).unwrap();
    symlink(base.join("out"), &feed).unwrap();
    let out = cap.call(CALL, &format!("{LABEL}\n{VERIFIER}")).unwrap();
    assert!(
        out.result.contains(": verified\n"),
        "the held directory, not the link: {}",
        out.result
    );
}

#[test]
fn input_that_is_not_two_plain_names_is_refused_before_any_open() {
    let rig = Rig::new("input");
    let cap = rig.cap();
    for bad in [
        "".to_owned(),
        LABEL.to_owned(),
        format!("{LABEL}\n"),
        format!("\n{VERIFIER}"),
        format!("..\n{VERIFIER}"),
        format!("{LABEL}\n.."),
        format!("/etc\n{VERIFIER}"),
        format!("{LABEL}/x\n{VERIFIER}"),
        format!("{LABEL}\n{VERIFIER}\nextra"),
        format!("{LABEL}\n{VERIFIER}\0"),
        format!("{}\n{VERIFIER}", "a".repeat(33)),
        format!("Sandbox\n{VERIFIER}"),
    ] {
        let e = cap.call(CALL, &bad).unwrap_err().reason;
        assert!(e.contains("input is the workdir label"), "{bad:?}: {e}");
    }
}

#[test]
fn a_profile_that_is_not_configured_is_refused_before_anything_is_opened() {
    let rig = Rig::new("noprofile");
    // The file exists and is valid; only the allow-list says no.
    let e = rig
        .cap()
        .call(CALL, &format!("{LABEL}\nother-verifier"))
        .unwrap_err()
        .reason;
    assert!(e.contains("is not configured"), "{e}");
    let e = rig
        .cap()
        .call(CALL, &format!("other\n{VERIFIER}"))
        .unwrap_err()
        .reason;
    assert!(e.contains("is not configured"), "{e}");
}

#[test]
fn the_call_is_declared_observe_at_zero_cost_with_two_closed_facts() {
    let rig = Rig::new("spec");
    let specs = rig.cap().offers();
    assert_eq!(specs.len(), 1);
    let s = &specs[0];
    assert_eq!(s.name, CALL);
    assert_eq!(s.max_cost_micros, 0);
    assert_eq!(s.facts.len(), 2);
    assert_eq!(s.inputs.len(), 2);
}

#[test]
fn config_checks_refuse_a_bad_directory_profile_or_bound() {
    let rig = Rig::new("config");
    let p = |l: &str, v: &str| (l.to_owned(), v.to_owned());
    let good = [p(LABEL, VERIFIER)];
    assert!(
        TaskReceipt::new(&rig.dir, &good, None).is_ok(),
        "the control"
    );
    assert!(TaskReceipt::new(Path::new("relative/dir"), &good, None).is_err());
    assert!(TaskReceipt::new(&rig.dir.join("..").join("x"), &good, None).is_err());
    assert!(TaskReceipt::new(&rig.dir.join("missing"), &good, None).is_err());
    let afile = rig.dir.join("afile");
    File::create(&afile).unwrap();
    assert!(
        TaskReceipt::new(&afile, &good, None).is_err(),
        "a file is not a directory"
    );
    assert!(TaskReceipt::new(&rig.dir, &[p("Bad", VERIFIER)], None).is_err());
    assert!(TaskReceipt::new(&rig.dir, &[p(LABEL, "a/b")], None).is_err());
    assert!(TaskReceipt::new(&rig.dir, &[p(LABEL, ""),], None).is_err());
    assert!(
        TaskReceipt::new(&rig.dir, &[p(LABEL, VERIFIER), p(LABEL, VERIFIER)], None).is_err(),
        "a duplicate"
    );
    let many: Vec<(String, String)> = (0..17).map(|i| (format!("l{i}"), "v".to_owned())).collect();
    assert!(
        TaskReceipt::new(&rig.dir, &many[..16], None).is_ok(),
        "sixteen is allowed"
    );
    assert!(
        TaskReceipt::new(&rig.dir, &many, None).is_err(),
        "seventeen is not"
    );
    assert!(TaskReceipt::new(&rig.dir, &good, Some(59)).is_err());
    assert!(TaskReceipt::new(&rig.dir, &good, Some(60)).is_ok());
    assert!(TaskReceipt::new(&rig.dir, &good, Some(31_536_000)).is_ok());
    assert!(TaskReceipt::new(&rig.dir, &good, Some(31_536_001)).is_err());
}

#[test]
fn a_symlink_given_as_the_directory_is_resolved_once_at_start_and_then_held() {
    let rig = Rig::new("rootlink");
    let alias = rig.dir.with_file_name(format!(
        "{}-alias",
        rig.dir.file_name().unwrap().to_str().unwrap()
    ));
    let _ = std::fs::remove_file(&alias);
    symlink(&rig.dir, &alias).unwrap();
    let now = rig.now;
    let cap = TaskReceipt::new(&alias, &[(LABEL.into(), VERIFIER.into())], None)
        .unwrap()
        .with_clock(Arc::new(move || at(now)));
    assert!(
        rig.call(&cap).is_ok(),
        "the startup path is canonicalised, as FilePages does"
    );
}
