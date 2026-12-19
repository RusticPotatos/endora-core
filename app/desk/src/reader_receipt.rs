//! Owner requests (work #267), infrastructure: the read-back adapters, read-only, for a **trusted
//! exporter**. [`FsSpoolLocator`] answers where a task id sits by name only (it never opens a file
//! and never follows a link). [`FsReceiptReader`] reads `RECEIPTS/LABEL/VERIFIER/ID.json` with the
//! `reader_envelope.rs` pattern: `lstat` the root, `lstat` the file (a link or anything but a
//! regular file is refused without being opened), a plain open, `fstat` compared with the `lstat`
//! (same device and inode), the 64 KiB cap, a bounded read, the root's `lstat` again.
//!
//! What it is not: it is not `O_NOFOLLOW`. A FIFO raced in between the `lstat` and the open blocks
//! the plain open; the busy gate admits one read at a time, so that stalls one request thread and
//! every other read answers busy at once. Ancestors are followed. A replace-and-restore between the
//! two root observations, or a link that resolves to the same inode, is not detected. These limits
//! are accepted only because the receipts and spool trees are owned by the runner account and
//! mounted read-only into the Desk; if they ever become writable by anything untrusted, this is
//! the wrong reader.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, TryLockError};

use crate::owner_json;
use crate::owner_receipt::{Location, MAX_RECEIPT_BYTES};
use crate::owner_request::{is_core_task_id, is_label};
use crate::owner_submit::{ReceiptPort, ReceiptRead, SpoolPort};
use crate::reader_envelope::read_capped;

/// The promoter's private quarantine: a sibling of the spool, never one of its states.
pub const QUARANTINE_NAME: &str = "promoter_quarantine";

/// The spool's four states.
pub const SPOOL_DIRS: [&str; 4] = ["pending", "running", "done", "rejected"];

/// The quarantine next to `spool`.
#[must_use]
pub fn default_quarantine(spool: &Path) -> PathBuf {
    spool.parent().map_or_else(
        || PathBuf::from(QUARANTINE_NAME),
        |p| p.join(QUARANTINE_NAME),
    )
}

/// Where a task id sits, by name only.
#[derive(Debug, Clone)]
pub struct FsSpoolLocator {
    dirs: Vec<(Location, PathBuf)>,
}

impl FsSpoolLocator {
    /// A locator over the inbox, the spool root and the quarantine (default: next to the spool).
    #[must_use]
    pub fn new(inbox: &Path, spool: &Path, quarantine: Option<&Path>) -> Self {
        let q = quarantine.map_or_else(|| default_quarantine(spool), Path::to_owned);
        // Most advanced first; the quarantine last, so a refusal never shadows a live task.
        let dirs = vec![
            (Location::Done, spool.join("done")),
            (Location::Rejected, spool.join("rejected")),
            (Location::Running, spool.join("running")),
            (Location::Pending, spool.join("pending")),
            (Location::Inbox, inbox.to_owned()),
            (Location::Quarantine, q),
        ];
        Self { dirs }
    }
}

impl SpoolPort for FsSpoolLocator {
    fn locate(&self, task_id: &str) -> Option<Location> {
        if !is_core_task_id(task_id) {
            return None;
        }
        let name = format!("{task_id}.json");
        self.dirs.iter().find_map(|(loc, dir)| {
            let dir_ok = std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
            let file_ok = dir_ok
                && std::fs::symlink_metadata(dir.join(&name))
                    .is_ok_and(|m| m.file_type().is_file());
            file_ok.then_some(*loc)
        })
    }

    fn taken(&self, task_id: &str) -> bool {
        let exact = format!("{task_id}.json");
        let prefix = format!("{task_id}.");
        self.dirs.iter().any(|(_, dir)| {
            std::fs::read_dir(dir).is_ok_and(|it| {
                it.filter_map(Result::ok).any(|e| {
                    e.file_name().to_str().is_some_and(|n| {
                        n == exact || (n.starts_with(&prefix) && n.ends_with(".json"))
                    })
                })
            })
        })
    }
}

/// The test seam: called with `after_root_lstat`, `after_lstat` and `after_read`.
pub type Between = Arc<dyn Fn(&str) + Send + Sync>;

/// Receipts, read one at a time.
pub struct FsReceiptReader {
    root: PathBuf,
    between: Option<Between>,
    gate: Mutex<()>,
}

impl FsReceiptReader {
    /// A reader of the receipts root.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            between: None,
            gate: Mutex::new(()),
        }
    }

    /// The same reader with the deterministic seam (tests).
    #[must_use]
    pub fn with_between(mut self, between: Between) -> Self {
        self.between = Some(between);
        self
    }

    fn hook(&self, stage: &str) {
        if let Some(b) = &self.between {
            b(stage);
        }
    }

    fn root_id(&self) -> Option<(u64, u64)> {
        let m = std::fs::symlink_metadata(&self.root).ok()?;
        (m.is_dir() && !m.file_type().is_symlink()).then(|| (m.dev(), m.ino()))
    }

    fn read_locked(&self, label: &str, verifier: &str, task_id: &str) -> ReceiptRead {
        // No receipts root at all holds no receipt (as the descriptor-walk reference says); a
        // root that is a link or not a directory cannot be trusted.
        if std::fs::symlink_metadata(&self.root)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return ReceiptRead::Missing;
        }
        let Some(start) = self.root_id() else {
            return ReceiptRead::Unreadable;
        };
        self.hook("after_root_lstat");
        let path = self
            .root
            .join(label)
            .join(verifier)
            .join(format!("{task_id}.json"));
        let seen = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ReceiptRead::Missing,
            Err(_) => return ReceiptRead::Unreadable,
        };
        if !seen.file_type().is_file() {
            return ReceiptRead::Unreadable;
        }
        self.hook("after_lstat");
        // A plain open: it follows links, and a FIFO raced in here blocks it (the busy gate stays
        // held by this thread meanwhile).
        let Ok(mut f) = std::fs::File::open(&path) else {
            return ReceiptRead::Unreadable;
        };
        let Ok(opened) = f.metadata() else {
            return ReceiptRead::Unreadable;
        };
        if !opened.is_file()
            || (opened.dev(), opened.ino()) != (seen.dev(), seen.ino())
            || opened.len() > MAX_RECEIPT_BYTES
        {
            return ReceiptRead::Unreadable;
        }
        let Ok(raw) = read_capped(&mut f, MAX_RECEIPT_BYTES) else {
            return ReceiptRead::Unreadable;
        };
        drop(f);
        self.hook("after_read");
        if self.root_id() != Some(start) || raw.len() as u64 > MAX_RECEIPT_BYTES {
            return ReceiptRead::Unreadable;
        }
        match owner_json::parse(&raw, true) {
            Ok(p) if !p.lone_surrogate && matches!(p.value, owner_json::Json::Obj(_)) => {
                ReceiptRead::Ok(p.value)
            }
            _ => ReceiptRead::Unreadable,
        }
    }
}

impl ReceiptPort for FsReceiptReader {
    fn read(&self, label: &str, verifier: &str, task_id: &str) -> ReceiptRead {
        if !is_label(label) || !is_label(verifier) || !is_core_task_id(task_id) {
            return ReceiptRead::Unreadable;
        }
        let _held = match self.gate.try_lock() {
            Ok(g) => g,
            // The gate guards no data, so a panic elsewhere left nothing to repair.
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return ReceiptRead::Busy,
        };
        self.read_locked(label, verifier, task_id)
    }
}
