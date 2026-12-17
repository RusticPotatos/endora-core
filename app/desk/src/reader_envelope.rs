//! The one real [`EnvelopeReader`] (work #247): the envelope check's history and freshness files,
//! looked at and read, never written. It opens exactly two names joined to the configured
//! directory, the history first, and nothing it could find by listing (it never lists).
//!
//! Threat model (locked): a trusted exporter owns the directory and every ancestor (T1) and
//! publishes only regular files, each by an atomic rename inside the directory (T2); the Desk sees
//! the directory through a read-only mount, which stops the Desk from writing but is not a boundary
//! against the exporter (T3). Inside that model the reader defends against accidents and damaged or
//! stale data: a missing file, a wrong type, an oversized or growing file, a replaced file, a
//! misconfigured symbolic link, unreadable permissions (T4). A hostile writer inside the directory is
//! outside the model.
//!
//! Per file: `lstat` (a symbolic link or anything but a regular file present at that moment is
//! refused without being opened), a plain read-only open, `fstat` of the opened descriptor compared
//! with the `lstat` (same regular file, same device and inode: an identity check), the size against
//! the cap, a read of at most the cap plus one byte, then the directory's `lstat` again. What this is
//! not: it is not `O_NOFOLLOW`. A symbolic link raced in between `lstat` and open that resolves to
//! the same inode passes (the content is still the file the `lstat` saw); a FIFO raced in blocks the
//! open, which the Desk's busy gate contains to one request thread; ancestors of the directory are
//! followed. The directory comparison establishes that the directory had the same identity at the
//! two observed endpoints; it is not proof against a replace-and-restore sequence in between.
//!
//! Every OS error maps to a closed fault; its message is dropped, never shown or logged.

use std::io::Read;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::envelopes::{
    DirFault, FileFault, HISTORY_CAP, HISTORY_FILE, Input, META_CAP, META_FILE,
};
use crate::ports::EnvelopeReader;

/// Reads the two files from one directory.
#[derive(Debug, Clone)]
pub struct FileEnvelopeReader {
    dir: PathBuf,
}

/// Why one file could not be had: its own fault, or the directory cannot be searched.
enum Miss {
    Fault(FileFault),
    DirUnreadable,
}

impl FileEnvelopeReader {
    /// A reader of `dir` (the `envelope-dir` line).
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    /// The read, with `between` run after each file's `lstat` and before its open (the seam the
    /// replacement tests use; production passes a no-op).
    pub(crate) fn read_with(&self, between: &dyn Fn(&str)) -> Input {
        let dir_id = match std::fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Input::DirFault(DirFault::Missing);
            }
            Err(_) => return Input::DirFault(DirFault::Unreadable),
            Ok(m) if m.file_type().is_symlink() => return Input::DirFault(DirFault::Symlink),
            Ok(m) if !m.is_dir() => return Input::DirFault(DirFault::NotADirectory),
            Ok(m) => (m.dev(), m.ino()),
        };
        let history = match self.read_one(HISTORY_FILE, HISTORY_CAP, dir_id, &|| {
            between(HISTORY_FILE);
        }) {
            Err(Miss::DirUnreadable) => return Input::DirFault(DirFault::Unreadable),
            Err(Miss::Fault(f)) => Err(f),
            Ok(None) => Err(FileFault::Missing),
            Ok(Some(bytes)) => Ok(bytes),
        };
        let meta = match self.read_one(META_FILE, META_CAP, dir_id, &|| between(META_FILE)) {
            Err(Miss::DirUnreadable) => return Input::DirFault(DirFault::Unreadable),
            Err(Miss::Fault(f)) => Err(f),
            Ok(found) => Ok(found),
        };
        Input::Files { history, meta }
    }

    /// One file: `Ok(None)` when it does not exist.
    fn read_one(
        &self,
        name: &str,
        cap: u64,
        dir_id: (u64, u64),
        between: &dyn Fn(),
    ) -> Result<Option<Vec<u8>>, Miss> {
        let path = self.dir.join(name);
        let seen = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // The entry cannot even be looked at: the directory is not searchable.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(Miss::DirUnreadable);
            }
            Err(_) => return Err(Miss::Fault(FileFault::Unreadable)),
        };
        if seen.file_type().is_symlink() {
            return Err(Miss::Fault(FileFault::Symlink));
        }
        if !seen.is_file() {
            return Err(Miss::Fault(FileFault::NotRegular));
        }
        between();
        let mut f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Miss::Fault(FileFault::Changed));
            }
            Err(_) => return Err(Miss::Fault(FileFault::Unreadable)),
        };
        let opened = f
            .metadata()
            .map_err(|_| Miss::Fault(FileFault::Unreadable))?;
        if !opened.is_file() || opened.dev() != seen.dev() || opened.ino() != seen.ino() {
            return Err(Miss::Fault(FileFault::Changed));
        }
        if opened.len() > cap {
            return Err(Miss::Fault(FileFault::TooLarge));
        }
        let bytes = read_capped(&mut f, cap).map_err(|_| Miss::Fault(FileFault::Unreadable))?;
        if bytes.len() as u64 > cap {
            return Err(Miss::Fault(FileFault::TooLarge));
        }
        match std::fs::symlink_metadata(&self.dir) {
            Ok(m) if !m.file_type().is_symlink() && (m.dev(), m.ino()) == dir_id => {}
            _ => return Err(Miss::Fault(FileFault::Changed)),
        }
        Ok(Some(bytes))
    }
}

impl EnvelopeReader for FileEnvelopeReader {
    fn read(&self) -> Input {
        self.read_with(&|_| {})
    }
}

/// Reads at most `cap + 1` bytes, so a file that grows while it is read cannot fill memory; a
/// result longer than `cap` means "too large" to the caller, never a partial read.
pub(crate) fn read_capped(r: &mut dyn Read, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(cap.saturating_add(1)).read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
#[path = "../tests/envelope_seam/mod.rs"]
mod seam_tests;
