//! The revoke notice store (ADR 0159, Slice 8c, D24): the filesystem adapter of
//! [`PairingNoticeStore`]. One signed `revoke` per pairing waits as `DB.pairing-keys/OWN_ID.notice`
//! between two processes (`pair revoke` writes it; `serve` serves or pushes it). Beside the key
//! files and under the same directory rules (mode 0700, not a symlink); each file is mode 0600,
//! made with `create_new` (a second put is `Exists`), read without following a link (a symlink or a
//! loose mode is `Unsafe`), at most 65,536 bytes either way. `remove` is idempotent. Files only:
//! no network and no crypto here. The 8b `forget` unlinks only the `.pk8`, so a notice outlives
//! its key.

use std::path::PathBuf;

use crate::application::{MAX_BODY_BYTES, NoticeStoreError, PairingNoticeStore};
use crate::domain::pairing::PeerId;

/// The notice files in one key directory.
pub struct FsPairingNoticeStore {
    dir: PathBuf,
}

impl FsPairingNoticeStore {
    /// The store over `dir`, made with mode 0700 when missing; a directory that is a symlink or
    /// has any group or other bit is refused.
    ///
    /// # Errors
    /// [`NoticeStoreError::Unsafe`].
    pub fn open(dir: PathBuf) -> Result<Self, NoticeStoreError> {
        files::ensure_dir(&dir)?;
        Ok(Self { dir })
    }

    /// A view that never makes `dir`: when it is missing nothing is kept and nothing can be put.
    ///
    /// # Errors
    /// [`NoticeStoreError::Unsafe`] for a present directory that is not private.
    pub fn open_read_only(dir: PathBuf) -> Result<Self, NoticeStoreError> {
        files::check_dir_if_present(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, own_id: &PeerId) -> PathBuf {
        self.dir.join(format!("{own_id}.notice"))
    }
}

impl PairingNoticeStore for FsPairingNoticeStore {
    fn put(&self, own_id: &PeerId, bytes: &[u8]) -> Result<(), NoticeStoreError> {
        if bytes.len() > MAX_BODY_BYTES {
            return Err(NoticeStoreError::TooLarge);
        }
        files::write_new(&self.dir, &self.path(own_id), bytes)
    }

    fn get(&self, own_id: &PeerId) -> Result<Option<Vec<u8>>, NoticeStoreError> {
        if !files::dir_present(&self.dir)? {
            return Ok(None);
        }
        files::read(&self.path(own_id), MAX_BODY_BYTES)
    }

    fn remove(&self, own_id: &PeerId) -> Result<(), NoticeStoreError> {
        match std::fs::remove_file(self.path(own_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(NoticeStoreError::Io),
        }
    }
}

/// The directory and the notice files, with explicit modes (the umask cannot widen them).
#[cfg(unix)]
mod files {
    use std::fs::{DirBuilder, File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use crate::application::NoticeStoreError;

    const PRIVATE_BITS: u32 = 0o077;

    fn check_dir(dir: &Path) -> Result<(), NoticeStoreError> {
        let meta = std::fs::symlink_metadata(dir).map_err(|_| NoticeStoreError::Unsafe)?;
        if !meta.is_dir() || meta.mode() & PRIVATE_BITS != 0 {
            return Err(NoticeStoreError::Unsafe);
        }
        Ok(())
    }

    pub(super) fn ensure_dir(dir: &Path) -> Result<(), NoticeStoreError> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(NoticeStoreError::Unsafe),
        }
        check_dir(dir)
    }

    pub(super) fn check_dir_if_present(dir: &Path) -> Result<(), NoticeStoreError> {
        dir_present(dir).map(|_| ())
    }

    /// Whether `dir` exists; a present directory must be private and not a link.
    pub(super) fn dir_present(dir: &Path) -> Result<bool, NoticeStoreError> {
        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(NoticeStoreError::Unsafe),
            Ok(_) => check_dir(dir).map(|()| true),
        }
    }

    pub(super) fn write_new(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), NoticeStoreError> {
        check_dir(dir)?;
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(NoticeStoreError::Exists);
            }
            Err(_) => return Err(NoticeStoreError::Io),
        };
        let written = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| File::open(dir)?.sync_all());
        if written.is_err() {
            let _ = std::fs::remove_file(path);
            return Err(NoticeStoreError::Io);
        }
        Ok(())
    }

    /// The file's bytes without following a link; `None` when it is absent.
    pub(super) fn read(path: &Path, cap: usize) -> Result<Option<Vec<u8>>, NoticeStoreError> {
        use rustix::fs::{Mode, OFlags, open};
        let fd = match open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) => return Err(NoticeStoreError::Unsafe),
            Err(_) => return Err(NoticeStoreError::Io),
        };
        let file = File::from(fd);
        let meta = file.metadata().map_err(|_| NoticeStoreError::Io)?;
        if !meta.file_type().is_file() || meta.mode() & PRIVATE_BITS != 0 {
            return Err(NoticeStoreError::Unsafe);
        }
        let mut out = Vec::new();
        let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
        file.take(limit)
            .read_to_end(&mut out)
            .map_err(|_| NoticeStoreError::Io)?;
        if out.len() > cap {
            return Err(NoticeStoreError::TooLarge);
        }
        Ok(Some(out))
    }
}

/// Notice files need Unix file modes; elsewhere every step is refused (fail closed).
#[cfg(not(unix))]
mod files {
    use std::path::Path;

    use crate::application::NoticeStoreError;

    pub(super) fn ensure_dir(_: &Path) -> Result<(), NoticeStoreError> {
        Err(NoticeStoreError::Unsafe)
    }

    pub(super) fn check_dir_if_present(_: &Path) -> Result<(), NoticeStoreError> {
        Err(NoticeStoreError::Unsafe)
    }

    pub(super) fn dir_present(_: &Path) -> Result<bool, NoticeStoreError> {
        Err(NoticeStoreError::Unsafe)
    }

    pub(super) fn write_new(_: &Path, _: &Path, _: &[u8]) -> Result<(), NoticeStoreError> {
        Err(NoticeStoreError::Unsafe)
    }

    pub(super) fn read(_: &Path, _: usize) -> Result<Option<Vec<u8>>, NoticeStoreError> {
        Err(NoticeStoreError::Unsafe)
    }
}
