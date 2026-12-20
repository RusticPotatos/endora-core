//! The bearer token: read from a regular 0600 file of this user, per call, bounded, and never
//! shown.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use endora_foundation::infrastructure::Beneath;

use super::{HaError, HaResult};

/// The longest token accepted, in characters.
pub const MAX_TOKEN_CHARS: usize = 512;

/// A credential. Its text forms are fixed; only [`Secret::reveal`] returns the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// The value, for the one header that carries it.
    #[must_use]
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

impl core::fmt::Display for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

/// Where the token is, and whose it must be. Read again on every call, so a replaced or
/// loosened file is refused at once.
#[derive(Clone)]
pub struct TokenFile {
    path: PathBuf,
    uid: u32,
}

impl TokenFile {
    /// The token file at `path`, which `uid` must own.
    #[must_use]
    pub fn new(path: &Path, uid: u32) -> Self {
        Self {
            path: path.to_path_buf(),
            uid,
        }
    }

    /// Reads the token now.
    ///
    /// # Errors
    /// See [`read_token_file`].
    pub fn read(&self) -> HaResult<Secret> {
        read_token_file(&self.path, self.uid)
    }
}

impl core::fmt::Debug for TokenFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TokenFile(redacted)")
    }
}

/// Reads the bearer token from a regular file owned by `expected_uid` with mode exactly 0600.
/// The parent directory is resolved once and held open; the final name is then opened under it
/// in one step, never through a link and never blocking, and every later check (regular file,
/// owner, mode) is made on that open descriptor, so no swap of the name between a check and the
/// open can change which file is read (a link, a pipe or a directory is refused). The read is
/// bounded. A parent directory that is a symlink is trusted, as the certified limits say (N7).
///
/// # Errors
/// `TOKEN_UNREADABLE`, `TOKEN_SYMLINK_REFUSED`, `TOKEN_NOT_REGULAR`, `TOKEN_WRONG_OWNER`,
/// `TOKEN_MODE_REFUSED`, `TOKEN_TOO_LARGE`, `TOKEN_EMPTY`, `TOKEN_MULTILINE` or
/// `TOKEN_BAD_CHARACTERS`: fixed codes that hold neither the path nor the token.
pub fn read_token_file(path: &Path, expected_uid: u32) -> HaResult<Secret> {
    read_token_file_with(path, expected_uid, &|| {})
}

/// [`read_token_file`] with a test seam: `between` runs once, after the parent is held and
/// before the final name is opened, which is where a writer racing the reader would strike. Not
/// for product use; nothing outside the tests passes anything but a no-op.
///
/// # Errors
/// As [`read_token_file`].
#[doc(hidden)]
pub fn read_token_file_with(
    path: &Path,
    expected_uid: u32,
    between: &dyn Fn(),
) -> HaResult<Secret> {
    let unreadable = HaError("TOKEN_UNREADABLE");
    // A trailing separator names a directory, never the token file; a name that is not text is
    // not one the certified grammar of paths holds.
    if path.as_os_str().as_encoded_bytes().ends_with(b"/") {
        return Err(unreadable);
    }
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or(unreadable)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let real = parent.canonicalize().map_err(|_| unreadable)?;
    let root = Beneath::open(&real).map_err(|_| unreadable)?;
    between();
    let Ok(file) = root.open_file(&[name]) else {
        // Refused at the open: say whether the name is a link (a fixed code, nothing opened).
        return Err(if real.join(name).read_link().is_ok() {
            HaError("TOKEN_SYMLINK_REFUSED")
        } else {
            unreadable
        });
    };
    let info = file.metadata().map_err(|_| unreadable)?;
    if !info.is_file() {
        return Err(HaError("TOKEN_NOT_REGULAR"));
    }
    if info.uid() != expected_uid {
        return Err(HaError("TOKEN_WRONG_OWNER"));
    }
    if info.mode() & 0o7777 != 0o600 {
        return Err(HaError("TOKEN_MODE_REFUSED"));
    }
    let mut data = Vec::with_capacity(MAX_TOKEN_CHARS + 3);
    file.take((MAX_TOKEN_CHARS + 3) as u64)
        .read_to_end(&mut data)
        .map_err(|_| unreadable)?;
    if data.len() > MAX_TOKEN_CHARS + 1 {
        return Err(HaError("TOKEN_TOO_LARGE"));
    }
    if data.last() == Some(&b'\n') {
        data.pop();
    }
    if data.is_empty() {
        return Err(HaError("TOKEN_EMPTY"));
    }
    if data.contains(&b'\n') {
        return Err(HaError("TOKEN_MULTILINE"));
    }
    if data.len() > MAX_TOKEN_CHARS {
        return Err(HaError("TOKEN_TOO_LARGE"));
    }
    if !data.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(HaError("TOKEN_BAD_CHARACTERS"));
    }
    String::from_utf8(data)
        .map(Secret)
        .map_err(|_| HaError("TOKEN_BAD_CHARACTERS"))
}
