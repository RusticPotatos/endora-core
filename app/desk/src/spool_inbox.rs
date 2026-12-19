//! Owner requests (work #267), infrastructure: the Desk's one write. [`FsInbox`] publishes one
//! validated request as `<task_id>.json` in the Desk's **dedicated inbox**: stage, fsync,
//! no-overwrite hard link (the commit point), directory fsync. The host promoter, not the Desk,
//! moves anything into the runner's spool.
//!
//! One critical section (a process-wide mutex) covers the admission count and the whole
//! publication, so two confirms can never both pass the same count. That count (inbox plus the
//! read-only `pending`) is advisory; the promoter's cap of eight under `spool.lock` is
//! authoritative.
//!
//! Typed outcomes: every failure before the link is definitely not published; a link that
//! reported failure but took effect, or whose effect could not be observed, and any failure
//! after the link (the directory fsync) is uncertain; a failed unlink of the stage after the link
//! changes nothing (the runner ignores `.tmp-` names).
//!
//! What safe Rust cannot give here is a no-follow open of the directory or an `openat` relative to
//! a pinned descriptor. That is acceptable only because the inbox is private to the Desk by
//! deployment (its parent is not writable by anything untrusted, and the container mounts the
//! inbox directory itself). This writer is not a defence against a Desk that is already
//! compromised: the promoter is.
//!
//! This is the only module that may create, link, chmod or remove a file under the inbox.

use std::fs::{File, OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::owner_request::{MAX_REQUEST_BYTES, Rejected, bad, hex, is_core_task_id};
use crate::owner_submit::{Entropy, InboxError, InboxPort};

/// The staging prefix every reader ignores.
pub const STAGING_PREFIX: &str = ".tmp-";

/// One step of the publication, for the fault-injection seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Opening the inbox root.
    RootOpen,
    /// Counting waiting requests.
    Count,
    /// Creating the stage.
    StageOpen,
    /// Writing the bytes.
    Write,
    /// Fsync of the stage.
    Fsync,
    /// The no-overwrite link (the commit point).
    Link,
    /// The look at the final name after a failed link.
    ObserveFinal,
    /// The look at the stage after a failed link.
    ObserveStage,
    /// Removing the stage after the link.
    StageUnlink,
    /// Fsync of the directory after the link.
    DirFsync,
}

/// What the seam does at a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Nothing: the step runs.
    None,
    /// The step does not run and reports an error.
    Fail,
    /// The step runs and then reports an error (a syscall that failed after succeeding).
    AfterEffect,
}

/// The seam: production uses none.
pub type Faults = Arc<dyn Fn(Step) -> Fault + Send + Sync>;

/// The answer of one look at the names after a failed link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// The final name is absent, or another inode than the stage.
    ProvenNotPublished,
    /// The final name is the staged inode.
    Published,
    /// A look failed, or the stage is gone while a final name exists.
    Uncertain,
}

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.json`: a request file name.
#[must_use]
pub fn is_request_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    let b = stem.as_bytes();
    (1..=81).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Regular request files in `dir` (never following a link).
///
/// # Errors
/// When the directory cannot be listed.
pub fn count_requests(dir: &Path) -> std::io::Result<usize> {
    let mut n = 0;
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        if name.to_str().is_some_and(is_request_name) && e.file_type()?.is_file() {
            n += 1;
        }
    }
    Ok(n)
}

/// The inbox writer.
pub struct FsInbox {
    root: PathBuf,
    pending: Option<PathBuf>,
    max_pending: usize,
    rng: Arc<dyn Entropy>,
    faults: Option<Faults>,
    lock: Mutex<()>,
}

fn unavailable(reason: &'static str) -> InboxError {
    InboxError::NotPublished(Rejected::new(503, "spool_unavailable", reason))
}

fn io_err() -> std::io::Error {
    std::io::Error::other("injected")
}

impl FsInbox {
    /// A writer into `root`, counting `pending` too (read-only) against `max_pending`.
    #[must_use]
    pub fn new(
        root: &Path,
        pending: Option<&Path>,
        max_pending: usize,
        rng: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            root: root.to_owned(),
            pending: pending.map(Path::to_owned),
            max_pending,
            rng,
            faults: None,
            lock: Mutex::new(()),
        }
    }

    /// The same writer with the fault-injection seam (tests).
    #[must_use]
    pub fn with_faults(mut self, faults: Faults) -> Self {
        self.faults = Some(faults);
        self
    }

    fn fault(&self, step: Step) -> Fault {
        self.faults.as_ref().map_or(Fault::None, |f| f(step))
    }

    /// Runs `op` unless the seam fails the step first; reports an error after it on `AfterEffect`.
    fn step<T>(&self, step: Step, op: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
        match self.fault(step) {
            Fault::Fail => Err(io_err()),
            Fault::None => op(),
            Fault::AfterEffect => {
                op()?;
                Err(io_err())
            }
        }
    }

    /// Inbox plus pending.
    fn waiting(&self) -> Result<usize, InboxError> {
        self.step(Step::Count, || {
            let mut n = count_requests(&self.root)?;
            if let Some(p) = &self.pending {
                n += count_requests(p)?;
            }
            Ok(n)
        })
        .map_err(|_| unavailable("count_failed"))
    }

    fn publish(&self, task_id: &str, data: &[u8]) -> Result<(), InboxError> {
        // The root: not a link, a directory, not writable by others; opened for the fsync.
        let seen = self
            .step(Step::RootOpen, || std::fs::symlink_metadata(&self.root))
            .map_err(|_| unavailable("root_open"))?;
        if seen.file_type().is_symlink() || !seen.is_dir() || seen.mode() & 0o002 != 0 {
            return Err(unavailable("root_unsafe"));
        }
        let dir = File::open(&self.root).map_err(|_| unavailable("root_open"))?;
        let opened = dir.metadata().map_err(|_| unavailable("root_open"))?;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(unavailable("root_unsafe"));
        }
        if self.waiting()? >= self.max_pending {
            return Err(InboxError::NotPublished(Rejected::new(
                429,
                "queue_full",
                "queue_full",
            )));
        }
        let mut r = [0u8; 8];
        self.rng.fill(&mut r).map_err(|_| {
            InboxError::NotPublished(Rejected::new(500, "internal_error", "unexpected"))
        })?;
        let stage = self.root.join(format!("{STAGING_PREFIX}d-{}", hex(&r)));
        let fin = self.root.join(format!("{task_id}.json"));
        // O_CREAT|O_EXCL: never follows a final symlink, never reuses a planted name.
        let mut f = self
            .step(Step::StageOpen, || {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o640)
                    .open(&stage)
            })
            .map_err(|_| unavailable("stage_open"))?;
        let outcome = self
            .before_link(&mut f, data)
            .and_then(|()| self.commit(&stage, &fin));
        drop(f);
        // Our own stage goes, whatever happened; cleanup never changes the outcome (the runner
        // and the promoter ignore a leftover `.tmp-` name).
        let _ = self.step(Step::StageUnlink, || std::fs::remove_file(&stage));
        outcome?;
        // The commit point is behind us: nothing below may say that nothing was queued.
        self.step(Step::DirFsync, || dir.sync_all())
            .map_err(|_| InboxError::Uncertain)
    }

    fn before_link(&self, f: &mut File, data: &[u8]) -> Result<(), InboxError> {
        // fchmod: a hostile umask cannot change the mode.
        self.step(Step::Write, || {
            f.set_permissions(Permissions::from_mode(0o640))?;
            f.write_all(data)
        })
        .map_err(|_| unavailable("stage_write_failed"))?;
        self.step(Step::Fsync, || f.sync_all())
            .map_err(|_| unavailable("stage_fsync_failed"))
    }

    fn commit(&self, stage: &Path, fin: &Path) -> Result<(), InboxError> {
        match self.step(Step::Link, || std::fs::hard_link(stage, fin)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(
                InboxError::NotPublished(Rejected::new(409, "task_exists", "final_exists")),
            ),
            Err(_) => match self.took_effect(stage, fin) {
                Effect::ProvenNotPublished => Err(unavailable("link_failed")),
                Effect::Published | Effect::Uncertain => Err(InboxError::Uncertain),
            },
        }
    }

    /// After a link that reported failure: what do the names prove? Never a bool.
    fn took_effect(&self, stage: &Path, fin: &Path) -> Effect {
        let b = match self.step(Step::ObserveFinal, || std::fs::symlink_metadata(fin)) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Effect::ProvenNotPublished;
            }
            Err(_) => return Effect::Uncertain,
        };
        let Ok(a) = self.step(Step::ObserveStage, || std::fs::symlink_metadata(stage)) else {
            return Effect::Uncertain;
        };
        if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
            Effect::Published
        } else {
            Effect::ProvenNotPublished
        }
    }
}

impl InboxPort for FsInbox {
    fn submit(&self, task_id: &str, data: &[u8]) -> Result<(), InboxError> {
        if !is_core_task_id(task_id) {
            return Err(InboxError::NotPublished(bad("task_id_shape")));
        }
        if data.is_empty() {
            return Err(InboxError::NotPublished(bad("data_type")));
        }
        if data.len() > MAX_REQUEST_BYTES {
            return Err(InboxError::NotPublished(Rejected::new(
                413,
                "payload_too_large",
                "request_over_8k",
            )));
        }
        // The guarded data is nothing; a panic elsewhere left nothing to repair.
        let _held = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.publish(task_id, data)
    }
}
