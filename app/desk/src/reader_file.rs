//! The one real [`SnapshotReader`]: Core's `snapshot-file`, read and never written, with no
//! process started and no socket opened.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::ports::{ReadError, SnapshotReader};
use crate::view::{MAX_SNAPSHOT_BYTES, Snapshot, SnapshotError, parse_snapshot};

/// Reads `desk-v1` text from a file.
#[derive(Debug, Clone)]
pub struct FileSnapshotReader {
    path: PathBuf,
}

impl FileSnapshotReader {
    /// A reader of `path`.
    #[must_use]
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
        }
    }
}

impl SnapshotReader for FileSnapshotReader {
    fn read(&self) -> Result<Snapshot, ReadError> {
        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ReadError::Missing),
            Err(e) => return Err(ReadError::Unreadable(format!("{}", e.kind()))),
        };
        let meta = f
            .metadata()
            .map_err(|e| ReadError::Unreadable(format!("{}", e.kind())))?;
        if !meta.is_file() {
            return Err(ReadError::Unreadable("not a regular file".into()));
        }
        if meta.len() > MAX_SNAPSHOT_BYTES as u64 {
            return Err(ReadError::Corrupt("the file is too large to read".into()));
        }
        // Read at most the cap plus one byte, so a file that grows while read cannot fill memory.
        let mut bytes = Vec::new();
        f.by_ref()
            .take(MAX_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| ReadError::Unreadable(format!("{}", e.kind())))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| ReadError::Corrupt("the file is not UTF-8 text".into()))?;
        parse_snapshot(&text).map_err(|e| match e {
            SnapshotError::Corrupt(m) => ReadError::Corrupt(m),
            SnapshotError::UnknownSchema(s) => ReadError::UnknownSchema(s),
        })
    }
}
