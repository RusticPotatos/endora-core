//! The one way into Core: a file it wrote. Read only, fail closed.

mod common;
use common::world;
use endora_desk::ports::{ReadError, SnapshotReader};
use endora_desk::reader_file::FileSnapshotReader;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("endora-desk-reader-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_real_snapshot_file_is_read_and_left_exactly_as_it_was() {
    let d = dir("ok");
    let w = world(&[("web", "boom", false)]);
    w.fail_for_a_while();
    let p = d.join("snapshot.json");
    std::fs::write(&p, w.snapshot()).unwrap();
    let before = std::fs::metadata(&p).unwrap().modified().unwrap();
    let r = FileSnapshotReader::new(&p);
    let s = r.read().unwrap();
    assert_eq!(s.goals[0].title, "watch web");
    assert_eq!(r.read().unwrap(), s, "a second read agrees");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), w.snapshot());
    assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), before);
}

#[test]
fn a_missing_a_damaged_and_a_foreign_file_are_each_named() {
    let d = dir("bad");
    let p = d.join("snapshot.json");
    let r = FileSnapshotReader::new(&p);
    assert_eq!(r.read().unwrap_err(), ReadError::Missing);
    std::fs::write(&p, "{ half a file").unwrap();
    assert!(matches!(r.read().unwrap_err(), ReadError::Corrupt(_)));
    std::fs::write(&p, r#"{"schema":"other-v9"}"#).unwrap();
    assert_eq!(
        r.read().unwrap_err(),
        ReadError::UnknownSchema("other-v9".into())
    );
    // A new good file after a bad one is picked up (no stale cache of the failure).
    let w = world(&[("web", "boom", true)]);
    std::fs::write(&p, w.snapshot()).unwrap();
    assert!(r.read().is_ok());
    // A directory where the file should be.
    let dp = d.join("adir");
    std::fs::create_dir_all(&dp).unwrap();
    assert!(matches!(
        FileSnapshotReader::new(&dp).read().unwrap_err(),
        ReadError::Unreadable(_)
    ));
}

#[test]
fn a_file_over_the_cap_is_refused_without_reading_it_whole() {
    let d = dir("big");
    let p = d.join("snapshot.json");
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(20 * 1024 * 1024).unwrap();
    match FileSnapshotReader::new(&p).read().unwrap_err() {
        ReadError::Corrupt(m) => assert!(m.contains("too large"), "{m}"),
        other => panic!("{other:?}"),
    }
}
