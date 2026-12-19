//! Owner requests (work #267): the filesystem adapters against scratch directories. The inbox
//! writer's typed outcomes under fault injection at each step (the mirror's `TestB4` and `TestR2`),
//! the spool attacks (dangling link, live link, FIFO, hard-link alias, planted stage, link root,
//! world-writable root), admission under concurrency (`TestB3`), the locator, and the receipt
//! reader's accepted limits (`TestB5`): it states them, it does not pretend to detect them.

mod owner_support;
use owner_support::*;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use endora_desk::owner_receipt::Location;
use endora_desk::owner_submit::{
    InboxError, InboxPort, OwnerSubmit, ReceiptPort, ReceiptRead, SpoolPort,
};
use endora_desk::reader_receipt::{FsReceiptReader, FsSpoolLocator};
use endora_desk::spool_inbox::{Fault, FsInbox, Step};

const TID: &str = "t-20261217T120000Z-0a1b2c";
const DATA: &[u8] = b"{\"x\": 1}\n";

fn inbox_at(root: &Path) -> FsInbox {
    FsInbox::new(root, None, 8, counter())
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn code_of(e: &InboxError) -> (u16, &'static str, &'static str) {
    match e {
        InboxError::NotPublished(r) => (r.status, r.code, r.reason),
        InboxError::Uncertain => (202, "outcome_uncertain", "uncertain"),
        InboxError::Other => (0, "other", "other"),
    }
}

#[test]
fn publishes_the_bytes_as_a_0640_file_and_leaves_no_stage() {
    let d = scratch("pub");
    inbox_at(&d).submit(TID, DATA).unwrap();
    assert_eq!(names(&d), vec![format!("{TID}.json")]);
    let p = d.join(format!("{TID}.json"));
    assert_eq!(std::fs::read(&p).unwrap(), DATA);
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o640
    );
    // A second publication of the same id never overwrites.
    let e = inbox_at(&d).submit(TID, b"{}\n").unwrap_err();
    assert_eq!(code_of(&e), (409, "task_exists", "final_exists"));
    assert_eq!(std::fs::read(&p).unwrap(), DATA);
    assert_eq!(names(&d).len(), 1);
}

#[test]
fn what_sits_at_the_final_name_is_task_exists_and_is_left_untouched() {
    // Dangling link, live link, FIFO, hard-link alias.
    let d = scratch("final");
    let outside = scratch("outside");
    let target = outside.join("target");
    std::fs::write(&target, b"keep").unwrap();
    type Plant = Box<dyn Fn(&Path)>;
    let cases: Vec<Plant> = vec![
        Box::new(|p: &Path| symlink("/nonexistent-owner-target", p).unwrap()),
        Box::new({
            let t = target.clone();
            move |p: &Path| symlink(&t, p).unwrap()
        }),
        Box::new(|p: &Path| {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(p)
                    .status()
                    .unwrap()
                    .success()
            );
        }),
        Box::new({
            let t = target.clone();
            move |p: &Path| std::fs::hard_link(&t, p).unwrap()
        }),
    ];
    for plant in cases {
        let fin = d.join(format!("{TID}.json"));
        let _ = std::fs::remove_file(&fin);
        plant(&fin);
        let before = std::fs::symlink_metadata(&fin).unwrap();
        let e = inbox_at(&d).submit(TID, DATA).unwrap_err();
        assert_eq!(code_of(&e).1, "task_exists");
        let after = std::fs::symlink_metadata(&fin).unwrap();
        assert_eq!((before.ino(), before.mode()), (after.ino(), after.mode()));
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(names(&d), vec![format!("{TID}.json")], "no stage left");
    }
}

#[test]
fn an_unsafe_root_is_refused_before_anything_is_written() {
    let base = scratch("root");
    let real = base.join("real");
    std::fs::create_dir(&real).unwrap();
    let link = base.join("link");
    symlink(&real, &link).unwrap();
    let e = inbox_at(&link).submit(TID, DATA).unwrap_err();
    assert_eq!(code_of(&e).1, "spool_unavailable");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = inbox_at(&real).submit(TID, DATA).unwrap_err();
    assert_eq!(code_of(&e), (503, "spool_unavailable", "root_unsafe"));
    let e = inbox_at(&base.join("missing"))
        .submit(TID, DATA)
        .unwrap_err();
    assert_eq!(code_of(&e).1, "spool_unavailable");
    assert!(names(&real).is_empty());
}

#[test]
fn the_advisory_count_covers_the_inbox_and_pending_and_ignores_other_entries() {
    let base = scratch("count");
    let (inbox, pending) = (base.join("inbox"), base.join("pending"));
    std::fs::create_dir(&inbox).unwrap();
    std::fs::create_dir(&pending).unwrap();
    for n in 0..4 {
        std::fs::write(
            pending.join(format!("t-20261217T120000Z-00000{n}.json")),
            b"{}",
        )
        .unwrap();
    }
    for n in 0..3 {
        std::fs::write(
            inbox.join(format!("t-20261217T120000Z-11111{n}.json")),
            b"{}",
        )
        .unwrap();
    }
    // Not counted: a stage, a link, a directory.
    std::fs::write(inbox.join(".tmp-d-00"), b"{}").unwrap();
    symlink(
        "/nonexistent-owner-target",
        inbox.join("t-20261217T120000Z-222222.json"),
    )
    .unwrap();
    std::fs::create_dir(inbox.join("t-20261217T120000Z-333333.json")).unwrap();
    let w = FsInbox::new(&inbox, Some(&pending), 8, counter());
    w.submit(TID, DATA).unwrap();
    let e = w.submit("t-20261217T120000Z-0a1b2d", DATA).unwrap_err();
    assert_eq!(code_of(&e), (429, "queue_full", "queue_full"));
}

#[test]
fn a_planted_stage_name_is_a_refusal_and_is_left_untouched() {
    let d = scratch("stage");
    // The counter's first draw for the stage name is fixed: plant every name it could use first.
    let probe = scratch("stage-probe");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let w = inbox_at(&probe).with_faults({
        let seen = seen.clone();
        let probe = probe.clone();
        Arc::new(move |s| {
            if s == Step::Write {
                for n in names(&probe) {
                    seen.lock().unwrap().push(n);
                }
            }
            Fault::None
        })
    });
    w.submit(TID, DATA).unwrap();
    let stage = seen.lock().unwrap()[0].clone();
    assert!(stage.starts_with(".tmp-"));
    std::fs::write(d.join(&stage), b"planted").unwrap();
    let e = inbox_at(&d).submit(TID, DATA).unwrap_err();
    assert_eq!(code_of(&e), (503, "spool_unavailable", "stage_open"));
    assert_eq!(std::fs::read(d.join(&stage)).unwrap(), b"planted");
    assert_eq!(names(&d), vec![stage]);
}

fn faulty(root: &Path, at: Step, how: Fault) -> FsInbox {
    inbox_at(root).with_faults(Arc::new(move |s| if s == at { how } else { Fault::None }))
}

#[test]
fn every_failure_before_the_link_is_definitely_not_published_and_leaves_nothing() {
    for (step, reason) in [
        (Step::RootOpen, "root_open"),
        (Step::Count, "count_failed"),
        (Step::StageOpen, "stage_open"),
        (Step::Write, "stage_write_failed"),
        (Step::Fsync, "stage_fsync_failed"),
    ] {
        let d = scratch("before");
        let e = faulty(&d, step, Fault::Fail).submit(TID, DATA).unwrap_err();
        assert_eq!(code_of(&e), (503, "spool_unavailable", reason), "{step:?}");
        assert!(names(&d).is_empty(), "{step:?}: {:?}", names(&d));
    }
}

#[test]
fn a_failed_link_is_uncertain_unless_the_names_prove_it_did_nothing() {
    // The link did nothing and the look proves it: definite.
    let d = scratch("link-none");
    let e = faulty(&d, Step::Link, Fault::Fail)
        .submit(TID, DATA)
        .unwrap_err();
    assert_eq!(code_of(&e), (503, "spool_unavailable", "link_failed"));
    assert!(names(&d).is_empty());
    // The link took effect and reported failure: uncertain, the file stays.
    let d = scratch("link-took");
    let e = faulty(&d, Step::Link, Fault::AfterEffect)
        .submit(TID, DATA)
        .unwrap_err();
    assert_eq!(e, InboxError::Uncertain);
    assert_eq!(names(&d), vec![format!("{TID}.json")]);
    // The link took effect, and the look itself fails: still uncertain (a failed look proves nothing).
    for look in [Step::ObserveFinal, Step::ObserveStage] {
        let d = scratch("link-look");
        let w = inbox_at(&d).with_faults(Arc::new(move |s| match s {
            Step::Link => Fault::AfterEffect,
            s if s == look => Fault::Fail,
            _ => Fault::None,
        }));
        assert_eq!(
            w.submit(TID, DATA).unwrap_err(),
            InboxError::Uncertain,
            "{look:?}"
        );
    }
    // The link did nothing but the look at the final name fails: uncertain, not definite.
    let d = scratch("link-blind");
    let w = inbox_at(&d).with_faults(Arc::new(|s| match s {
        Step::Link | Step::ObserveFinal => Fault::Fail,
        _ => Fault::None,
    }));
    assert_eq!(w.submit(TID, DATA).unwrap_err(), InboxError::Uncertain);
}

#[test]
fn after_the_commit_point_only_the_directory_fsync_can_make_it_uncertain() {
    let d = scratch("dirsync");
    let e = faulty(&d, Step::DirFsync, Fault::Fail)
        .submit(TID, DATA)
        .unwrap_err();
    assert_eq!(e, InboxError::Uncertain);
    assert_eq!(names(&d), vec![format!("{TID}.json")]);
    // A failed stage cleanup after the link changes nothing: published.
    let d = scratch("unlink");
    faulty(&d, Step::StageUnlink, Fault::Fail)
        .submit(TID, DATA)
        .unwrap();
    let left: Vec<String> = names(&d);
    assert!(left.contains(&format!("{TID}.json")));
    assert!(
        left.iter().any(|n| n.starts_with(".tmp-")),
        "the stage is left, ignored by readers"
    );
}

/// Probe P2 (review B3): two confirms with distinct tokens at seven waiting: one wins, one is full.
#[test]
fn distinct_confirms_at_seven_waiting_end_at_eight() {
    let base = scratch("race");
    let (inbox, pending) = (base.join("inbox"), base.join("pending"));
    std::fs::create_dir(&inbox).unwrap();
    std::fs::create_dir(&pending).unwrap();
    for n in 0..7 {
        std::fs::write(
            pending.join(format!("t-20261217T110000Z-00000{n}.json")),
            b"{}",
        )
        .unwrap();
    }
    let rng = counter();
    let clock = TestClock::new();
    let owner = Arc::new(OwnerSubmit::new(
        policy(),
        [7u8; 32],
        Box::new(clock),
        rng.clone(),
        Box::new(FsInbox::new(&inbox, Some(&pending), 8, rng)),
        Box::new(FsSpoolLocator::new(&inbox, &base, None)),
        Box::new(FsReceiptReader::new(&base.join("receipts"))),
    ));
    let pairs: Vec<(String, String)> = (0..2)
        .map(|_| {
            let r = owner.handle(&preview_req("repair sandbox-roster/py-unittest", OWNER));
            (
                r.body["token"].as_str().unwrap().into(),
                r.body["csrf"].as_str().unwrap().into(),
            )
        })
        .collect();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let hs: Vec<_> = pairs
        .into_iter()
        .map(|(t, c)| {
            let (o, b) = (owner.clone(), barrier.clone());
            std::thread::spawn(move || {
                b.wait();
                o.handle(&confirm_req(&t, &c, OWNER, None)).status
            })
        })
        .collect();
    let mut got: Vec<u16> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    got.sort_unstable();
    assert_eq!(got, vec![200, 429]);
    assert_eq!(
        names(&inbox)
            .iter()
            .filter(|n| n.ends_with(".json"))
            .count(),
        1
    );
}

fn spool_tree(base: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let spool = base.join("spool");
    for d in ["pending", "running", "done", "rejected"] {
        std::fs::create_dir_all(spool.join(d)).unwrap();
    }
    let inbox = base.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    (inbox, spool)
}

#[test]
fn the_locator_looks_most_advanced_first_quarantine_last_by_name_only() {
    let base = scratch("locate");
    let (inbox, spool) = spool_tree(&base);
    let q = base.join("promoter_quarantine");
    std::fs::create_dir(&q).unwrap();
    let l = FsSpoolLocator::new(&inbox, &spool, None);
    let f = format!("{TID}.json");
    assert_eq!(l.locate(TID), None);
    std::fs::write(q.join(&f), b"").unwrap();
    assert_eq!(l.locate(TID), Some(Location::Quarantine));
    std::fs::write(inbox.join(&f), b"").unwrap();
    assert_eq!(
        l.locate(TID),
        Some(Location::Inbox),
        "a refusal never shadows a live task"
    );
    std::fs::write(spool.join("pending").join(&f), b"").unwrap();
    assert_eq!(l.locate(TID), Some(Location::Pending));
    // A link or a FIFO is not a request file: ignored, never followed or opened.
    symlink(
        spool.join("pending").join(&f),
        spool.join("running").join(&f),
    )
    .unwrap();
    assert_eq!(l.locate(TID), Some(Location::Pending));
    assert!(
        std::process::Command::new("mkfifo")
            .arg(spool.join("done").join(&f))
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(l.locate(TID), Some(Location::Pending));
    // `taken` also sees collision-suffixed names.
    let other = "t-20261217T120000Z-ffffff";
    assert!(!l.taken(other));
    std::fs::write(spool.join("rejected").join(format!("{other}.1.json")), b"").unwrap();
    assert!(l.taken(other));
    assert!(l.locate(other).is_none());
}

fn receipts_tree(base: &Path) -> std::path::PathBuf {
    let r = base.join("receipts");
    std::fs::create_dir_all(r.join("sandbox-roster").join("py-unittest")).unwrap();
    r
}

fn receipt_path(root: &Path) -> std::path::PathBuf {
    root.join("sandbox-roster")
        .join("py-unittest")
        .join(format!("{TID}.json"))
}

#[test]
fn the_receipt_reader_reads_strict_regular_bounded_files_only() {
    let base = scratch("receipt");
    let root = receipts_tree(&base);
    let r = FsReceiptReader::new(&root);
    assert_eq!(
        r.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Missing
    );
    let good = endora_desk::owner_json::canonical(&receipt(TID, PROFILE, "verified"));
    std::fs::write(receipt_path(&root), &good).unwrap();
    assert!(matches!(
        r.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Ok(_)
    ));
    for bad in [
        b"{\"a\":1,\"a\":2}".to_vec(),
        b"{\"a\":1.5}".to_vec(),
        b"[1]".to_vec(),
        b"not json".to_vec(),
        vec![b' '; 64 * 1024 + 1],
    ] {
        std::fs::write(receipt_path(&root), &bad).unwrap();
        assert_eq!(
            r.read("sandbox-roster", "py-unittest", TID),
            ReceiptRead::Unreadable
        );
    }
    std::fs::remove_file(receipt_path(&root)).unwrap();
    let elsewhere = base.join("elsewhere.json");
    std::fs::write(&elsewhere, &good).unwrap();
    symlink(&elsewhere, receipt_path(&root)).unwrap();
    assert_eq!(
        r.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Unreadable
    );
    assert_eq!(r.read("Bad", "py-unittest", TID), ReceiptRead::Unreadable);
    // No receipts root holds no receipt; a root that is a link cannot be trusted.
    let none = FsReceiptReader::new(&base.join("no-such-root"));
    assert_eq!(
        none.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Missing
    );
    let linked = base.join("receipts-link");
    symlink(&root, &linked).unwrap();
    let via_link = FsReceiptReader::new(&linked);
    assert_eq!(
        via_link.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Unreadable
    );
    assert_eq!(
        r.read("sandbox-roster", "py-unittest", "../x"),
        ReceiptRead::Unreadable
    );
}

#[test]
fn a_swap_between_the_observations_is_caught_when_the_identity_changes() {
    let base = scratch("swap");
    let root = receipts_tree(&base);
    let good = endora_desk::owner_json::canonical(&receipt(TID, PROFILE, "verified"));
    std::fs::write(receipt_path(&root), &good).unwrap();
    // A different file put in place after the lstat: a different inode.
    let p = receipt_path(&root);
    let r = FsReceiptReader::new(&root).with_between(Arc::new(move |stage| {
        if stage == "after_lstat" {
            let tmp = p.with_extension("new");
            std::fs::write(&tmp, b"{}").unwrap();
            std::fs::rename(&tmp, &p).unwrap();
        }
    }));
    assert_eq!(
        r.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Unreadable
    );
    // The root swapped after the read: a different root identity.
    std::fs::write(receipt_path(&root), &good).unwrap();
    let (root2, moved) = (root.clone(), base.join("receipts-old"));
    let r = FsReceiptReader::new(&root).with_between(Arc::new(move |stage| {
        if stage == "after_read" {
            std::fs::rename(&root2, &moved).unwrap();
            std::fs::create_dir(&root2).unwrap();
        }
    }));
    assert_eq!(
        r.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Unreadable
    );
}

/// The accepted limit (R3), stated: a FIFO raced in after the lstat blocks the plain open; the busy
/// gate keeps every other read answering `busy` at once, and the stuck thread is the cost.
/// A FIFO already sitting at the receipt name is refused at the `lstat`, before any open, so it
/// cannot stall a reader thread (only a FIFO raced in after the `lstat` can, see the next test).
#[test]
fn a_fifo_at_rest_is_unreadable_without_ever_being_opened() {
    let base = scratch("fifo-rest");
    let root = receipts_tree(&base);
    let p = receipt_path(&root);
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .unwrap()
            .success()
    );
    let reader = Arc::new(FsReceiptReader::new(&root));
    let r = reader.clone();
    let t = std::thread::spawn(move || r.read("sandbox-roster", "py-unittest", TID));
    let started = std::time::Instant::now();
    while !t.is_finished() && started.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let finished = t.is_finished();
    if !finished {
        // Release the stuck open so the test ends; the assertion below still fails.
        drop(std::fs::OpenOptions::new().write(true).open(&p).unwrap());
    }
    let got = t.join().unwrap();
    assert!(finished, "a FIFO at rest must never be opened");
    assert_eq!(got, ReceiptRead::Unreadable);
}

#[test]
fn a_raced_fifo_stalls_one_thread_and_every_other_read_is_busy() {
    let base = scratch("fifo");
    let root = receipts_tree(&base);
    let good = endora_desk::owner_json::canonical(&receipt(TID, PROFILE, "verified"));
    std::fs::write(receipt_path(&root), &good).unwrap();
    let p = receipt_path(&root);
    let reader = Arc::new(
        FsReceiptReader::new(&root).with_between(Arc::new(move |stage| {
            if stage == "after_lstat" {
                std::fs::remove_file(&p).unwrap();
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(&p)
                        .status()
                        .unwrap()
                        .success()
                );
            }
        })),
    );
    let stuck = {
        let r = reader.clone();
        std::thread::spawn(move || r.read("sandbox-roster", "py-unittest", TID))
    };
    std::thread::sleep(Duration::from_millis(300));
    assert!(!stuck.is_finished(), "the plain open blocks on the FIFO");
    assert_eq!(
        reader.read("sandbox-roster", "py-unittest", TID),
        ReceiptRead::Busy
    );
    // Release the stuck thread: a writer opens the FIFO; the reader then refuses what it found.
    let w = std::fs::OpenOptions::new()
        .write(true)
        .open(receipt_path(&root))
        .unwrap();
    drop(w);
    assert_eq!(stuck.join().unwrap(), ReceiptRead::Unreadable);
}
