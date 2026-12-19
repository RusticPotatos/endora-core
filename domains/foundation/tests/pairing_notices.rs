//! The revoke notice store (ADR 0159, Slice 8c, section 6.4): `FsPairingNoticeStore` keeps one
//! signed `revoke` per pairing as `DB.pairing-keys/OWN_ID.notice` between two processes. Mode
//! 0600, `create_new` (a second put is `Exists`), never through a symlink (`Unsafe`), a loose mode
//! is `Unsafe`, at most 65,536 bytes (`TooLarge`), `remove` idempotent, and the directory checks
//! of `RingPairingCrypto` (0700, not a link). Each rule is shown failing on the broken input.

#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use endora_foundation::application::{NoticeStoreError, PairingNoticeStore};
use endora_foundation::domain::pairing::PeerId;
use endora_foundation::infrastructure::FsPairingNoticeStore;

const ID: PeerId = PeerId([7; 16]);
const OTHER: PeerId = PeerId([9; 16]);

struct Lab {
    root: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("pair-notice-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }
    fn keys(&self) -> PathBuf {
        self.root.join("core.db.pairing-keys")
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

fn notice_path(dir: &Path, id: &PeerId) -> PathBuf {
    dir.join(format!("{id}.notice"))
}

#[test]
fn put_makes_one_private_file_and_get_reads_it_back() {
    let lab = Lab::new("put");
    let store = FsPairingNoticeStore::open(lab.keys()).unwrap();
    assert_eq!(mode(&lab.keys()), 0o700, "the directory is made private");
    assert_eq!(store.get(&ID), Ok(None), "nothing kept yet");
    store.put(&ID, b"{\"type\":\"revoke\"}").unwrap();
    let file = notice_path(&lab.keys(), &ID);
    assert_eq!(mode(&file), 0o600);
    assert_eq!(store.get(&ID), Ok(Some(b"{\"type\":\"revoke\"}".to_vec())));
    // create_new: a second put never replaces the first.
    assert_eq!(store.put(&ID, b"other"), Err(NoticeStoreError::Exists));
    assert_eq!(store.get(&ID), Ok(Some(b"{\"type\":\"revoke\"}".to_vec())));
    assert_eq!(store.get(&OTHER), Ok(None), "one file per pairing");
}

#[test]
fn the_cap_is_65536_bytes_and_one_more_is_too_large() {
    let lab = Lab::new("cap");
    let store = FsPairingNoticeStore::open(lab.keys()).unwrap();
    store.put(&ID, &vec![b'a'; 65_536]).unwrap();
    assert_eq!(store.get(&ID).unwrap().map(|b| b.len()), Some(65_536));
    assert_eq!(
        store.put(&OTHER, &vec![b'a'; 65_537]),
        Err(NoticeStoreError::TooLarge)
    );
    assert!(
        !notice_path(&lab.keys(), &OTHER).exists(),
        "a refused put leaves no file"
    );
    // A file grown on disk past the cap is refused on read too.
    std::fs::write(notice_path(&lab.keys(), &OTHER), vec![b'a'; 65_537]).unwrap();
    std::fs::set_permissions(
        notice_path(&lab.keys(), &OTHER),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(store.get(&OTHER), Err(NoticeStoreError::TooLarge));
}

#[test]
fn a_symlinked_notice_is_unsafe_and_its_target_is_never_touched() {
    let lab = Lab::new("link");
    let store = FsPairingNoticeStore::open(lab.keys()).unwrap();
    let target = lab.root.join("target");
    std::fs::write(&target, b"planted").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, notice_path(&lab.keys(), &ID)).unwrap();
    assert_eq!(store.get(&ID), Err(NoticeStoreError::Unsafe));
    assert_eq!(store.put(&ID, b"x"), Err(NoticeStoreError::Exists));
    assert_eq!(std::fs::read(&target).unwrap(), b"planted");
}

#[test]
fn a_loose_file_mode_is_unsafe() {
    let lab = Lab::new("loose");
    let store = FsPairingNoticeStore::open(lab.keys()).unwrap();
    store.put(&ID, b"notice").unwrap();
    std::fs::set_permissions(
        notice_path(&lab.keys(), &ID),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(store.get(&ID), Err(NoticeStoreError::Unsafe));
}

#[test]
fn remove_is_idempotent() {
    let lab = Lab::new("remove");
    let store = FsPairingNoticeStore::open(lab.keys()).unwrap();
    assert_eq!(store.remove(&ID), Ok(()), "absent is not an error");
    store.put(&ID, b"notice").unwrap();
    assert_eq!(store.remove(&ID), Ok(()));
    assert_eq!(store.get(&ID), Ok(None));
    assert_eq!(store.remove(&ID), Ok(()));
    store.put(&ID, b"again").unwrap();
    assert_eq!(store.get(&ID), Ok(Some(b"again".to_vec())));
}

#[test]
fn the_directory_checks_are_those_of_the_key_directory() {
    let lab = Lab::new("dir");
    // A directory with group or other bits is refused.
    std::fs::create_dir(lab.keys()).unwrap();
    std::fs::set_permissions(lab.keys(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        FsPairingNoticeStore::open(lab.keys()).err(),
        Some(NoticeStoreError::Unsafe)
    );
    assert_eq!(
        FsPairingNoticeStore::open_read_only(lab.keys()).err(),
        Some(NoticeStoreError::Unsafe)
    );
    // A symlinked directory is refused even when its target is private.
    let real = lab.root.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let linked = lab.root.join("linked");
    symlink(&real, &linked).unwrap();
    assert_eq!(
        FsPairingNoticeStore::open(linked).err(),
        Some(NoticeStoreError::Unsafe)
    );
    // The read-only view never makes the directory and sees nothing kept.
    let missing = lab.root.join("missing");
    let view = FsPairingNoticeStore::open_read_only(missing.clone()).unwrap();
    assert_eq!(view.get(&ID), Ok(None));
    assert_eq!(view.remove(&ID), Ok(()));
    assert!(!missing.exists());
    // A directory loosened after open refuses each step.
    let ok = FsPairingNoticeStore::open(real.clone()).unwrap();
    ok.put(&ID, b"n").unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(ok.get(&ID), Err(NoticeStoreError::Unsafe));
    assert_eq!(ok.put(&OTHER, b"n"), Err(NoticeStoreError::Unsafe));
}

#[test]
fn the_codes_carry_no_input() {
    for (e, code) in [
        (NoticeStoreError::Exists, "NOTICE_EXISTS"),
        (NoticeStoreError::TooLarge, "NOTICE_TOO_LARGE"),
        (NoticeStoreError::Unsafe, "NOTICE_UNSAFE"),
        (NoticeStoreError::Io, "NOTICE_IO"),
    ] {
        assert_eq!(e.code(), code);
    }
}
