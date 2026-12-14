//! The snapshot sink: a whole file replaced atomically, so a reader in another process sees the
//! old document or the new one and never half of either.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Writes `text` to `path` through a temporary file in the same directory (written, synced, then
/// renamed over `path`). The file is mode 644: it is made to be read by another process, and the
/// directory's own mode is what limits who can reach it. It holds no secret (see
/// `application::snapshot`).
///
/// # Errors
/// A short reason when the directory is missing or cannot be written; no partial file is left.
pub fn write_snapshot_file(path: &Path, text: &str) -> Result<(), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} is not a file path", path.display()))?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (mut f, tmp) = create_temporary(dir, name)
        .map_err(|e| format!("cannot write {}: {}", path.display(), e.kind()))?;
    // `tmp` is a regular file this call created exclusively, so removing it on failure removes
    // nothing that was there before.
    let result = write_then_rename(&mut f, &tmp, path, text);
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("cannot write {}: {}", path.display(), e.kind()))
}

/// How many fresh names are tried before giving up when each is found already taken.
const CREATE_ATTEMPTS: u32 = 16;

/// Creates a new, empty temporary file beside the snapshot. The name is unique to this call (process
/// id, a per-process counter and the clock), and the file is opened with `create_new`
/// (`O_CREAT | O_EXCL`), which never follows a symlink and never opens an existing entry: an
/// entry planted at the name makes the attempt fail and the next name is tried, up to a small bound.
fn create_temporary(dir: &Path, name: &str) -> std::io::Result<(std::fs::File, PathBuf)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last = None;
    for _ in 0..CREATE_ATTEMPTS {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let tmp = dir.join(format!(".{name}.tmp-{}-{seq}-{nanos}", std::process::id()));
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o644);
        }
        match o.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::AlreadyExists)))
}

fn write_then_rename(
    f: &mut std::fs::File,
    tmp: &Path,
    path: &Path,
    text: &str,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The umask may have narrowed it; the mode is part of the contract.
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    // Make the rename itself durable (best effort: some filesystems cannot sync a directory).
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}
