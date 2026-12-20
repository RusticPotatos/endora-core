//! Opening a file under a directory that was opened once, without ever following a link.
//!
//! A pathname check followed by a pathname open (`symlink_metadata`, `canonicalize`, then
//! `File::open`) names a file twice, and a writer that can change the directory between the two
//! steps can have the second one land somewhere else: another file, a file outside the tree, or a
//! pipe that blocks forever. [`Beneath`] holds the root directory open and walks every path part
//! with `openat`, refusing a link at each step (`O_NOFOLLOW`, with `O_DIRECTORY` for the parts that
//! must be directories), so the descriptor it returns is a plain file or directory entry that was
//! found by walking real directories from that root. The last part is opened without blocking
//! (`O_NONBLOCK`, no controlling terminal), so a named pipe or device put in its place returns at
//! once and the caller can see from the descriptor's own metadata that it is not a plain file.
//!
//! This is the only place the workspace does this, so the safe `rustix` calls (the workspace
//! forbids `unsafe`) live here and callers see a small, closed interface. On a platform without
//! `openat` the walk falls back to refusing links by name, step by step: best effort, not race-free.

use std::fs::File;
use std::io;
use std::path::Path;

/// A directory held open, under which files are opened by name parts and never through a link.
#[derive(Debug)]
pub struct Beneath {
    #[cfg(unix)]
    root: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    root: std::path::PathBuf,
}

/// A part must be one plain name: no separator, no NUL, not `.` or `..`, not empty.
fn part_ok(part: &str) -> bool {
    !part.is_empty() && part != "." && part != ".." && !part.contains(['/', '\\', '\0'])
}

impl Beneath {
    /// Holds `dir` open. `dir` itself is not followed if it is a link (callers pass a resolved
    /// path); only the parts opened later are walked under it.
    ///
    /// # Errors
    /// The operating system's error when `dir` is not an openable directory.
    #[cfg(unix)]
    pub fn open(dir: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        let root = open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { root })
    }

    /// Holds `dir` (not on a platform with `openat`).
    ///
    /// # Errors
    /// The operating system's error when `dir` is not a directory.
    #[cfg(not(unix))]
    pub fn open(dir: &Path) -> io::Result<Self> {
        if !std::fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "not a directory",
            ));
        }
        Ok(Self {
            root: dir.to_path_buf(),
        })
    }

    /// The file named by `parts` under the root: every part but the last must be a real directory,
    /// the last whatever entry is there (never a link). The caller must check, on the returned
    /// file, that it is a plain file (`metadata().is_file()`) before reading it.
    ///
    /// # Errors
    /// `InvalidInput` for a part that is not a plain name or an empty list; otherwise the
    /// operating system's error (a link, a missing entry, a part that is not a directory).
    #[cfg(unix)]
    pub fn open_file(&self, parts: &[&str]) -> io::Result<File> {
        use rustix::fd::AsFd;
        use rustix::fs::{Mode, OFlags, openat};
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not a plain path part");
        let Some((last, dirs)) = parts.split_last() else {
            return Err(invalid());
        };
        if !parts.iter().all(|p| part_ok(p)) {
            return Err(invalid());
        }
        let walk = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut held: Option<rustix::fd::OwnedFd> = None;
        for part in dirs {
            let at = held.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
            held = Some(openat(at, *part, walk, Mode::empty())?);
        }
        let at = held.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
        let last_flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        Ok(File::from(openat(at, *last, last_flags, Mode::empty())?))
    }

    /// The same, without `openat`: each step is checked by name (best effort).
    ///
    /// # Errors
    /// As the unix form.
    #[cfg(not(unix))]
    pub fn open_file(&self, parts: &[&str]) -> io::Result<File> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not a plain path part");
        if parts.is_empty() || !parts.iter().all(|p| part_ok(p)) {
            return Err(invalid());
        }
        let mut path = self.root.clone();
        for part in parts {
            path.push(part);
            if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
                return Err(io::Error::other("a link is not followed"));
            }
        }
        File::open(path)
    }
}

impl Beneath {
    /// Walks every part but the last as a real directory (never a link) and returns the directory
    /// that holds the last part.
    #[cfg(unix)]
    fn parent_of<'p>(
        &self,
        parts: &[&'p str],
    ) -> io::Result<(Option<rustix::fd::OwnedFd>, &'p str)> {
        use rustix::fd::AsFd;
        use rustix::fs::{Mode, OFlags, openat};
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not a plain path part");
        let Some((last, dirs)) = parts.split_last() else {
            return Err(invalid());
        };
        if !parts.iter().all(|p| part_ok(p)) {
            return Err(invalid());
        }
        let walk = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut held: Option<rustix::fd::OwnedFd> = None;
        for part in dirs {
            let at = held.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
            held = Some(openat(at, *part, walk, Mode::empty())?);
        }
        Ok((held, last))
    }

    /// Creates the NEW file named by `parts` with `mode`, write only: every part but the last must
    /// be a real directory, and the last must not exist at all (`O_CREAT | O_EXCL | O_NOFOLLOW`), so
    /// an existing file, a link (even a dangling one) or a pipe is never opened or overwritten.
    ///
    /// # Errors
    /// `InvalidInput` for a part that is not a plain name; `AlreadyExists` (or the operating
    /// system's link error) when the entry exists; otherwise the operating system's error.
    #[cfg(unix)]
    pub fn create_new(&self, parts: &[&str], mode: u32) -> io::Result<File> {
        use rustix::fd::AsFd;
        use rustix::fs::{Mode, OFlags, RawMode, openat};
        let (held, last) = self.parent_of(parts)?;
        let at = held.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
        let flags = OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        // The permission bits only: `RawMode` is `u16` on macOS and `u32` on Linux, so the cast
        // is how one signature builds on both (rustix drops bits it has no flag for).
        let bits = (mode & 0o7777) as RawMode;
        Ok(File::from(openat(
            at,
            last,
            flags,
            Mode::from_raw_mode(bits),
        )?))
    }

    /// The same, without `openat`: each step is checked by name (best effort).
    ///
    /// # Errors
    /// As the unix form.
    #[cfg(not(unix))]
    pub fn create_new(&self, parts: &[&str], _mode: u32) -> io::Result<File> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not a plain path part");
        let Some((last, dirs)) = parts.split_last() else {
            return Err(invalid());
        };
        if !parts.iter().all(|p| part_ok(p)) {
            return Err(invalid());
        }
        let mut path = self.root.clone();
        for part in dirs {
            path.push(part);
            if !std::fs::symlink_metadata(&path)?.is_dir() {
                return Err(io::Error::other("a link is not followed"));
            }
        }
        path.push(last);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }

    /// Removes the entry named by `parts` (a file this process just created and failed to fill),
    /// walking the directories as [`Beneath::create_new`] does.
    ///
    /// # Errors
    /// As [`Beneath::create_new`].
    #[cfg(unix)]
    pub fn remove_file(&self, parts: &[&str]) -> io::Result<()> {
        use rustix::fd::AsFd;
        use rustix::fs::{AtFlags, unlinkat};
        let (held, last) = self.parent_of(parts)?;
        let at = held.as_ref().map_or_else(|| self.root.as_fd(), AsFd::as_fd);
        unlinkat(at, last, AtFlags::empty())?;
        Ok(())
    }

    /// The same, without `openat` (best effort).
    ///
    /// # Errors
    /// The operating system's error.
    #[cfg(not(unix))]
    pub fn remove_file(&self, parts: &[&str]) -> io::Result<()> {
        let mut path = self.root.clone();
        for part in parts {
            path.push(part);
        }
        std::fs::remove_file(path)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::symlink;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("beneath-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    #[test]
    fn a_plain_file_under_plain_directories_opens_and_reads() {
        let dir = scratch("plain");
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/c.json"), "{}").unwrap();
        let root = Beneath::open(&dir).unwrap();
        let mut body = String::new();
        root.open_file(&["a", "b", "c.json"])
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        assert_eq!(body, "{}");
        assert!(root.open_file(&["a", "b", "missing.json"]).is_err());
    }

    #[test]
    fn a_link_at_any_step_is_refused() {
        let dir = scratch("links");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/c.json"), "{}").unwrap();
        symlink(dir.join("real"), dir.join("dir-link")).unwrap();
        symlink(dir.join("real/c.json"), dir.join("real/file-link")).unwrap();
        let root = Beneath::open(&dir).unwrap();
        assert!(root.open_file(&["dir-link", "c.json"]).is_err());
        assert!(root.open_file(&["real", "file-link"]).is_err());
        assert!(root.open_file(&["real", "c.json"]).is_ok());
    }

    #[test]
    fn a_part_that_is_not_one_plain_name_is_refused_before_any_open() {
        let dir = scratch("parts");
        let root = Beneath::open(&dir).unwrap();
        for bad in [
            &[][..],
            &[""][..],
            &[".."][..],
            &["."][..],
            &["a/b"][..],
            &["a\0"][..],
            &["ok", ".."][..],
        ] {
            let e = root.open_file(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
    }

    #[test]
    fn the_root_is_held_even_when_its_path_is_swapped_for_a_link() {
        let base = scratch("swap");
        let feed = base.join("feed");
        std::fs::create_dir_all(&feed).unwrap();
        std::fs::write(feed.join("p"), "inside").unwrap();
        std::fs::create_dir_all(base.join("out")).unwrap();
        std::fs::write(base.join("out/p"), "outside").unwrap();
        let root = Beneath::open(&feed).unwrap();
        std::fs::rename(&feed, base.join("moved")).unwrap();
        symlink(base.join("out"), &feed).unwrap();
        let mut body = String::new();
        root.open_file(&["p"])
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        assert_eq!(body, "inside");
        assert!(
            Beneath::open(&feed).is_err(),
            "the root itself is not followed"
        );
    }
}
