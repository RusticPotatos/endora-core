//! The asset book on disk (Slice 7g, work #322): the SHA-256 adapter of the asset port, the strict
//! byte loader, and the owner-only, link-free, no-clobber file adapter.
//!
//! Every open goes through [`Beneath`]: each directory is walked with `openat` and `O_NOFOLLOW`, the
//! book itself is opened non-blocking (a named pipe in its place returns at once and fails the
//! plain-file check), and a new file is created with `O_EXCL | O_NOFOLLOW`, so a link, an existing
//! file or a pipe is never followed, read or overwritten. A book is loaded only when it is a plain
//! file owned by the caller with mode exactly `0600`, and only after the domain verified its chain
//! and scrubbed its spares and replacements ([`verify_book`]).

use std::io::{Read, Write};

use super::{Beneath, decode_document, sha256_hex};
use crate::domain::asset::{AssetError, AssetHasher, AssetResult, MAX_BOOK_BYTES, verify_book};
use crate::domain::responsibility::Raw;

/// The SHA-256 adapter of the asset domain's hash port.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256AssetHasher;

impl AssetHasher for Sha256AssetHasher {
    fn sha256_hex(&self, bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }
}

/// The book in `data`: at most [`MAX_BOOK_BYTES`], ASCII, one strict JSON object (no duplicate key,
/// no non-finite number, nesting within the decoder's depth), and a book [`verify_book`] accepts.
///
/// # Errors
/// `BOOK_TOO_LARGE`, `BOOK_INVALID`, and every refusal of [`verify_book`].
pub fn load_book_bytes(data: &[u8], hasher: &dyn AssetHasher) -> AssetResult<Raw> {
    if data.len() > MAX_BOOK_BYTES {
        return Err(AssetError::new("BOOK_TOO_LARGE"));
    }
    if !data.is_ascii() {
        return Err(AssetError::new("BOOK_INVALID"));
    }
    let book = decode_document(data).map_err(|_| AssetError::new("BOOK_INVALID"))?;
    verify_book(&book, hasher)?;
    Ok(book)
}

#[cfg(unix)]
fn owned_by_caller(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == rustix::process::getuid().as_raw()
}

#[cfg(not(unix))]
const fn owned_by_caller(_meta: &std::fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn owner_only(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777 == 0o600
}

#[cfg(not(unix))]
const fn owner_only(_meta: &std::fs::Metadata) -> bool {
    true
}

/// The book in the file named by `parts` under `root`: a plain file (never a link, a directory or
/// a pipe, at any step), owned by the caller, mode exactly `0600`, at most [`MAX_BOOK_BYTES`].
///
/// # Errors
/// `IO_REFUSED`, `BOOK_MODE`, `BOOK_TOO_LARGE`, and every refusal of [`load_book_bytes`].
pub fn read_book_file(
    root: &Beneath,
    parts: &[&str],
    hasher: &dyn AssetHasher,
) -> AssetResult<Raw> {
    let refused = || AssetError::new("IO_REFUSED");
    let file = root.open_file(parts).map_err(|_| refused())?;
    let meta = file.metadata().map_err(|_| refused())?;
    if !meta.is_file() || !owned_by_caller(&meta) {
        return Err(refused());
    }
    if !owner_only(&meta) {
        return Err(AssetError::new("BOOK_MODE"));
    }
    let cap = u64::try_from(MAX_BOOK_BYTES).unwrap_or(u64::MAX);
    if meta.len() > cap {
        return Err(AssetError::new("BOOK_TOO_LARGE"));
    }
    let mut data = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut data)
        .map_err(|_| refused())?;
    if data.len() > MAX_BOOK_BYTES {
        return Err(AssetError::new("BOOK_TOO_LARGE"));
    }
    load_book_bytes(&data, hasher)
}

/// Writes `data` to the NEW file named by `parts` under `root` with `mode`, or refuses: an existing
/// entry (a file, a link, even a dangling one) is never followed or overwritten. A file that could
/// not be filled and synced is removed.
///
/// # Errors
/// `IO_EXISTS` when the entry exists or is a link; `IO_ERROR` otherwise.
pub fn write_file_noclobber(
    root: &Beneath,
    parts: &[&str],
    data: &[u8],
    mode: u32,
) -> AssetResult<()> {
    let mut file = root.create_new(parts, mode).map_err(|e| {
        let exists = e.kind() == std::io::ErrorKind::AlreadyExists || is_link_error(&e);
        AssetError::new(if exists { "IO_EXISTS" } else { "IO_ERROR" })
    })?;
    let filled = set_mode(&file, mode)
        .and_then(|()| file.write_all(data))
        .and_then(|()| file.sync_all());
    if filled.is_err() {
        drop(file);
        let _ = root.remove_file(parts);
        return Err(AssetError::new("IO_ERROR"));
    }
    Ok(())
}

/// Whether the create failed on a link in the last place (`ELOOP` under `O_NOFOLLOW`).
#[cfg(unix)]
fn is_link_error(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
}

#[cfg(not(unix))]
const fn is_link_error(_e: &std::io::Error) -> bool {
    false
}

#[cfg(unix)]
fn set_mode(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
const fn set_mode(_file: &std::fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}
